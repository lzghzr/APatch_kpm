/* SPDX-License-Identifier: GPL-2.0-only */
/* Commands use the pinned NoMount wire protocol and the module's topology engine. */
static void nm_control_error(struct nm_payload* payload, int rc) {
  if (rc && !payload->status)
    payload->status = rc;
}

static int nm_control_prepare_inodes(void) {
  int rc = nm_activate_xattr_reads_locked();
  if (!rc)
    rc = nm_activate_xattr_writes_locked();
  if (!rc)
    rc = nm_activate_xattr_extra_locked();
  if (!rc)
    rc = nm_activate_mutation_guards_locked();
  return rc;
}

static int nm_control_rules(struct nm_payload* payload, bool add, size_t buffer_capacity) {
  unsigned int offset = payload->arg1, end = payload->data_size;
  if (end > buffer_capacity || offset > end)
    return -EINVAL;
  struct nm_topology_updates updates = {0};
  if (!add)
    nm_management_lock();
  while (offset < end) {
    unsigned int header = add ? sizeof(struct nm_rule_hdr) : sizeof(struct nm_del_hdr);
    if (end - offset < header) {
      nm_control_error(payload, -EINVAL);
      break;
    }
    struct nm_rule_hdr rule_header = {0};
    struct nm_del_hdr del_header;
    if (add)
      memcpy(&rule_header, payload->buffer + offset, header);
    else {
      memcpy(&del_header, payload->buffer + offset, header);
      rule_header.uid = del_header.uid;
      rule_header.uid_end = del_header.uid_end;
      rule_header.deny_start = del_header.deny_start;
      rule_header.deny_end = del_header.deny_end;
      rule_header.v_len = del_header.v_len;
    }
    unsigned int names = (unsigned int)rule_header.v_len + rule_header.r_len;
    if (!rule_header.v_len || rule_header.v_len >= 4096 || rule_header.r_len >= 4096 || names > end - offset - header) {
      nm_control_error(payload, -EINVAL);
      break;
    }
    const char* path = payload->buffer + offset + header;
    int rc;
    rc = nm_validate_rule_scope(rule_header.uid, rule_header.uid_end, rule_header.deny_start, rule_header.deny_end);
    if (rc) {
      nm_control_error(payload, rc);
      offset += header + names;
      continue;
    }
    // v2.4.1：无排除项的完整范围就是默认规则。只规范化线协议入口，
    // ADD、DEL 共用同一个键，GET_LIST 直接返回存储值。
    if (!rule_header.uid && rule_header.uid_end == (u32)-1 && !rule_header.deny_start && !rule_header.deny_end)
      rule_header.uid_end = 0;
    if (add) {
      // backing解析可进入VFS回调，必须在管理锁外完成。
      struct nomount_rule* rule =
          nm_alloc_scoped_rule(path + rule_header.v_len, rule_header.r_len, rule_header.flags, rule_header.uid,
                               rule_header.uid_end, rule_header.deny_start, rule_header.deny_end);
      if (IS_ERR(rule))
        rc = PTR_ERR(rule);
      else {
        nm_management_lock();
        rc = nm_topology_add_prepared_locked(path, rule_header.v_len, rule, &updates, nm_control_prepare_inodes);
        nm_management_unlock();
        if (rc)
          nm_rule_put(rule);
      }
    } else
      rc = nm_topology_remove_scope_locked(path, rule_header.v_len, rule_header.uid, rule_header.uid_end,
                                           rule_header.deny_start, rule_header.deny_end, &updates);
    nm_control_error(payload, rc);
    offset += header + names;
  }
  if (!add) {
    nm_management_unlock();
    if (!updates.rules.rules && !updates.leaves && !payload->status)
      payload->status = -ENOENT;
  }
  payload->arg1 = offset;
  nm_finish_topology_updates(&updates);
  return payload->status;
}

static int nm_control_list(struct nm_payload* payload, size_t buffer_capacity) {
  u32 index = 0, start = payload->arg1;
  unsigned int used = 0;
  int rc = 0;
  char* (*render_path)(const struct nm_path*, char*, int) = (void*)kallsyms_lookup_name_by_suffix("d_path");
  nm_management_lock();
  for (struct nm_topology_leaf* entry = nm_topology_leaves; entry; entry = entry->next) {
    if (entry->automatic)
      continue;
    struct nm_rule_array* array = nm_rules_load(entry->leaf->rules);
    if (!array)
      continue;
    for (u32 i = 0; i < array->count; i++) {
      struct nomount_rule* rule = array->rules[i];
      if (rule->inherit_backing)
        continue;  // 此保留目录由子规则重建，不能序列化成显式纯目录。
      if (index == (u32)-1) {
        rc = -EOVERFLOW;
        goto done;
      }
      if (index < start) {
        index++;
        continue;
      }
      unsigned int head_len = sizeof(struct nm_rule_hdr) + entry->leaf->v_len;
      unsigned int available = (unsigned int)(buffer_capacity - used);
      if (head_len > available) {
        if (!used)
          rc = -EOVERFLOW;
        goto done;
      }
      char* real = NULL;
      unsigned int real_len = 0;
      if (!(rule->flags & (NM_FLAG_VIRTUAL_DIR | NM_FLAG_WHITEOUT))) {
        if (!rule->r_path.dentry || !rule->r_path.mnt) {
          rc = -ESTALE;
          goto done;
        }
        if (!render_path) {
          rc = -EOPNOTSUPP;
          goto done;
        }
        // 管理锁保活规则及其 path；原生 d_path 处理 rename/mount 并发和 deleted 注记。
        // 暂借未写入的记录头容纳尾零，使恰好填满 payload 的合法记录仍可输出。
        real = render_path(&rule->r_path, payload->buffer + used, available);
        if (IS_ERR(real)) {
          rc = PTR_ERR(real);
          if (rc == -ENAMETOOLONG && used)
            rc = 0;  // 游标留在本条，下页以完整空间重试。
          goto done;
        }
        real_len = strlen(real);
        if (real_len > available - head_len) {
          if (!used)
            rc = -ENAMETOOLONG;
          goto done;
        }
        memmove(payload->buffer + used + head_len, real, real_len);
      }
      struct nm_rule_hdr header = {.flags = rule->flags,
                                   .uid = rule->target_uid,
                                   .uid_end = rule->uid_end,
                                   .deny_start = rule->deny_start,
                                   .deny_end = rule->deny_end,
                                   .v_len = entry->leaf->v_len,
                                   .r_len = real_len};
      memcpy(payload->buffer + used, &header, sizeof(header));
      used += sizeof(header);
      memcpy(payload->buffer + used, entry->leaf->paths, header.v_len);
      used += header.v_len;
      used += header.r_len;
      index++;
    }
  }
done:
  nm_management_unlock();
  payload->data_size = used;
  payload->arg1 = index;
  return rc;
}

static int nm_execute_payload(struct nm_payload* payload, size_t buffer_capacity) {
  if (!payload || payload->magic != NOMOUNT_MAGIC_SIG)
    return -EINVAL;
  payload->status = 0;
  if (!nm_management_mutex || !nm_topology_ready) {
    payload->status = -ENODEV;
    return -ENODEV;
  }
  int rc = 0;
  switch (payload->cmd) {
    case NM_CMD_GET_VERSION:
      payload->data_size = sizeof(NM_CONTROL_VERSION) - 1;
      memcpy(payload->buffer, NM_CONTROL_VERSION, payload->data_size);
      break;
    case NM_CMD_ADD_RULE:
    case NM_CMD_DEL_RULE:
      rc = nm_control_rules(payload, payload->cmd == NM_CMD_ADD_RULE, buffer_capacity);
      break;
    case NM_CMD_GET_LIST:
      rc = nm_control_list(payload, buffer_capacity);
      break;
    case NM_CMD_GET_UIDS:
      nm_uid_list(payload);
      break;
    case NM_CMD_ADD_UID:
    case NM_CMD_DEL_UID:
      nm_management_lock();
      rc = payload->cmd == NM_CMD_ADD_UID ? nm_uid_add(payload->target_uid) : nm_uid_del(payload->target_uid);
      nm_management_unlock();
      break;
    case NM_CMD_BLOCK_ISOLATED_UIDS:
      __atomic_store_n(&nm_block_isolated_uids, payload->arg1 != 0, __ATOMIC_RELAXED);
      break;
    case NM_CMD_GET_ISOLATED_STATE:
      payload->buffer[0] = __atomic_load_n(&nm_block_isolated_uids, __ATOMIC_RELAXED) ? '1' : '0';
      payload->buffer[1] = '\n';
      payload->data_size = 2;
      break;
    case NM_CMD_CLEAR_ALL:
    case NM_CMD_CLEAR_RULES:
    case NM_CMD_CLEAR_UIDS: {
      struct nm_topology_updates updates = {0};
      nm_management_lock();
      if (payload->cmd != NM_CMD_CLEAR_UIDS)
        rc = nm_topology_clear_locked(&updates);
      if (payload->cmd != NM_CMD_CLEAR_RULES)
        nm_uid_clear();
      nm_management_unlock();
      nm_finish_topology_updates(&updates);
      break;
    }
    default:
      rc = -EINVAL;
  }
  nm_control_error(payload, rc);
  return payload->status;
}
