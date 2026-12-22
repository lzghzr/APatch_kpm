/* SPDX-License-Identifier: GPL-2.0-or-later */
// generic_shutdown_super固定35／25条前缀；保存的sb／s_op跨原生BL保持在x19／x20。
static int nm_find_super_lifecycle_legacy(const uint32_t* src) {
  bool saved = nm_rule_entry_save(src[0]) && inst_is_sub_imm(src[1]);
  unsigned int at;
  if (saved) {
    if (!inst_get_sub_imm_sf(src[1]) || inst_get_sub_imm_rn(src[1]) != 31 || inst_get_sub_imm_rd(src[1]) != 31
        || inst_get_sub_imm_imm(src[1]) != 48 || !nm_rule_entry_save(src[2]) || !nm_rule_entry_save(src[3])
        || !nm_add_at(src[4], 29, 31, 16) || !nm_load(src[5], 3, 0) || inst_get_ldr_imm_rt(src[5]) != 8
        || !nm_move(src[6], 19, 0) || !inst_is_cbz(src[7]) || !inst_get_cbz_sf(src[7]) || inst_get_cbz_rt(src[7]) != 8
        || inst_get_cbz_label(src[7]) <= 108 || !nm_load_at(src[8], 20, 19, offsetof(struct nm_super_head, s_op)))
      return -EOPNOTSUPP;
    at = 9;
  } else {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[1]) || !nm_rule_entry_save(src[2])
        || !nm_move(src[3], 19, 0) || !nm_load(src[4], 3, 0) || inst_get_ldr_imm_rt(src[4]) != 1
        || !nm_load_at(src[5], 20, 0, offsetof(struct nm_super_head, s_op)) || !inst_is_cbz(src[6])
        || !inst_get_cbz_sf(src[6]) || inst_get_cbz_rt(src[6]) != 1 || inst_get_cbz_label(src[6]) <= 72)
      return -EOPNOTSUPP;
    at = 7;
  }
  unsigned int slot_at = saved ? 25 : 21;
  for (; at < slot_at; at++) {
    uint32_t inst = src[at];
    if (nm_move(inst, 0, 19) || inst_is_bl(inst))
      continue;
    if (nm_load(inst, 3, 19) && (inst_get_ldr_imm_rt(inst) == 0 || inst_get_ldr_imm_rt(inst) == 8))
      continue;
    if (inst_is_and_imm(inst) && inst_get_and_imm_sf(inst)
        && (inst_get_and_imm_rd(inst) == 0 || inst_get_and_imm_rd(inst) == 8)
        && inst_get_and_imm_rn(inst) == inst_get_and_imm_rd(inst))
      continue;
    if (nm_store(inst, 3, 19) && (inst_get_str_imm_rt(inst) == 0 || inst_get_str_imm_rt(inst) == 8))
      continue;
    // security对象为空时，恰好跳过一次释放与对应清零；不越过槽读取。
    if (at > 0 && at + 3 <= slot_at && inst_is_cbz(inst) && inst_get_cbz_sf(inst) && inst_get_cbz_rt(inst) == 0
        && inst_get_cbz_label(inst) == 12 && nm_load(src[at - 1], 3, 19) && inst_get_ldr_imm_rt(src[at - 1]) == 0
        && inst_is_bl(src[at + 1]) && nm_store_at(src[at + 2], 3, 31, 19, inst_get_ldr_imm_imm(src[at - 1]))) {
      at += 2;
      continue;
    }
    return -EOPNOTSUPP;
  }
  int callback = saved ? 8 : 1;
  if (!nm_load(src[at], 3, 20) || inst_get_ldr_imm_rt(src[at]) != callback || !inst_is_cbz(src[at + 1])
      || !inst_get_cbz_sf(src[at + 1]) || inst_get_cbz_rt(src[at + 1]) != callback
      || inst_get_cbz_label(src[at + 1]) <= (saved ? 32 : 8))
    return -EOPNOTSUPP;
  if (saved) {
    if (!nm_cfi_gate(&src[27], 8, 9, 8) || !nm_move(src[33], 0, 19) || !inst_is_blr(src[34])
        || inst_get_blr_rn(src[34]) != 8)
      return -EOPNOTSUPP;
  } else if (!nm_move(src[23], 0, 19) || !inst_is_blr(src[24]) || inst_get_blr_rn(src[24]) != 1) {
    return -EOPNOTSUPP;
  }
  int first = inst_get_ldr_imm_imm(src[at]) - (int)offsetof(struct nm_super_lifecycle_ops, put_super);
  if (first < 0 || first % 8 || first > 0x7fff - sizeof(struct nm_super_lifecycle_ops))
    return -EINVAL;
  struct_offset.sop_drop_inode = first + offsetof(struct nm_super_lifecycle_ops, drop_inode);
  struct_offset.sop_evict_inode = first + offsetof(struct nm_super_lifecycle_ops, evict_inode);
  return 0;
}

// 新GCC/Clang入口：先证实sb/s_op的保存，再只接受不改写x19/x20的已核对前缀。
// 最长到PAC目标的第45条；不在整个函数内搜索回调加载。
static int nm_find_super_lifecycle(const uint32_t* src) {
  int old = nm_find_super_lifecycle_legacy(src);
  if (!old || old == -EINVAL)
    return old;
  unsigned int i = 0;
  while (i < 6 && nm_vfs_frame_save(src[i])) i++;
  int root;
  unsigned int root_branch;
  if (i == 3 && nm_move(src[i], 19, 0)) {
    if (!nm_load(src[i + 1], 3, 0) || inst_get_ldr_imm_rt(src[i + 1]) != 1
        || !nm_load_at(src[i + 2], 20, 0, offsetof(struct nm_super_head, s_op)))
      return -EOPNOTSUPP;
    root = 1;
    i += 3;
    if (!inst_is_cbz(src[i]) || !inst_get_cbz_sf(src[i]) || inst_get_cbz_rt(src[i]) != root
        || inst_get_cbz_label(src[i]) <= 72)
      return -EOPNOTSUPP;
    root_branch = i++;
  } else {
    if ((i != 3 && i != 5 && i != 6) || !nm_load(src[i], 3, 0) || inst_get_ldr_imm_rt(src[i]) != 8
        || !nm_move(src[i + 1], 19, 0) || !inst_is_cbz(src[i + 2]) || !inst_get_cbz_sf(src[i + 2])
        || inst_get_cbz_rt(src[i + 2]) != 8 || inst_get_cbz_label(src[i + 2]) <= 80
        || !nm_load_at(src[i + 3], 20, 19, offsetof(struct nm_super_head, s_op)))
      return -EOPNOTSUPP;
    root = 8;
    root_branch = i + 2;
    i += 4;
  }
  for (; i < 36; i++) {
    uint32_t inst = src[i];
    if (nm_load(inst, 3, 20)) {
      int cb = inst_get_ldr_imm_rt(inst);
      if ((cb != 1 && cb != 8) || !inst_is_cbz(src[i + 1]) || !inst_get_cbz_sf(src[i + 1])
          || inst_get_cbz_rt(src[i + 1]) != cb)
        return -EOPNOTSUPP;
      unsigned int call = i + 2;
      if (inst_is_adrp(src[call])) {
        // CFI仅扩展为目标实际使用的2/3位旋转，其余关系与旧门禁逐项相同。
        const uint32_t* gate = &src[call];
        uint32_t rotate = gate[3];
        int bits = inst_is_extr(rotate) ? inst_get_extr_imm6(rotate) : -1;
        uint32_t normalized[6];
        for (unsigned j = 0; j < 6; j++) normalized[j] = gate[j];
        normalized[3] = (rotate & ~(63U << 10)) | (2U << 10);
        if ((bits != 2 && bits != 3) || !nm_cfi_gate(normalized, cb, 9, 8))
          return -EOPNOTSUPP;
        call += 6;
      }
      if (call + 1 >= 45 || (int)root_branch * 4 + inst_get_cbz_label(src[root_branch]) <= (int)(call + 1) * 4
          || inst_get_cbz_label(src[i + 1]) <= (int)(call - i) * 4 || !nm_move(src[call], 0, 19)
          || !inst_is_blr(src[call + 1]) || inst_get_blr_rn(src[call + 1]) != cb)
        return -EOPNOTSUPP;
      int first = inst_get_ldr_imm_imm(inst) - (int)offsetof(struct nm_super_lifecycle_ops, put_super);
      if (first < 0 || first % 8 || first > 0x7fff - sizeof(struct nm_super_lifecycle_ops))
        return -EINVAL;
      struct_offset.sop_drop_inode = first + offsetof(struct nm_super_lifecycle_ops, drop_inode);
      struct_offset.sop_evict_inode = first + offsetof(struct nm_super_lifecycle_ops, evict_inode);
      return 0;
    }
    if (nm_move(inst, 0, 19) || inst_is_bl(inst))
      continue;
    if (nm_load(inst, 3, 19) && (inst_get_ldr_imm_rt(inst) == 0 || inst_get_ldr_imm_rt(inst) == root))
      continue;
    if (inst_is_and_imm(inst) && inst_get_and_imm_sf(inst) && inst_get_and_imm_rd(inst) == root
        && inst_get_and_imm_rn(inst) == root && inst_get_and_imm_imm(inst) == 0xffffffffbfffffffULL)
      continue;
    if (nm_store(inst, 3, 19) && inst_get_str_imm_rt(inst) == root)
      continue;
    if (i + 2 < 36 && inst_is_cbz(inst) && inst_get_cbz_sf(inst) && inst_get_cbz_rt(inst) == 0
        && inst_get_cbz_label(inst) == 12 && nm_load(src[i - 1], 3, 19) && inst_get_ldr_imm_rt(src[i - 1]) == 0
        && inst_is_bl(src[i + 1]) && nm_store_at(src[i + 2], 3, 31, 19, inst_get_ldr_imm_imm(src[i - 1]))) {
      i += 2;
      continue;
    }
    // Android静态键的两条条件调用：分支恰好跳过整个全局访问，不改动已保存对象。
    if (i + 7 < 36 && inst_is_adrp(inst) && inst_get_adrp_rd(inst) == 8 && inst_is_add_imm(src[i + 1])
        && inst_get_add_imm_sf(src[i + 1]) && inst_get_add_imm_rd(src[i + 1]) == 8
        && inst_get_add_imm_rn(src[i + 1]) == 8 && inst_is_ldar(src[i + 2]) && inst_get_ldar_size(src[i + 2]) == 2
        && inst_get_ldar_rt(src[i + 2]) == 8 && inst_get_ldar_rn(src[i + 2]) == 8 && inst_is_cbz(src[i + 3])
        && !inst_get_cbz_sf(src[i + 3]) && inst_get_cbz_rt(src[i + 3]) == 8 && inst_get_cbz_label(src[i + 3]) == 20
        && inst_is_bl(src[i + 4]) && inst_is_adrp(src[i + 5]) && inst_get_adrp_rd(src[i + 5]) == 8
        && nm_load(src[i + 6], 3, 8) && inst_get_ldr_imm_rt(src[i + 6]) == 0 && inst_is_bl(src[i + 7])) {
      i += 7;
      continue;
    }
    return -EOPNOTSUPP;
  }
  return -EOPNOTSUPP;
}

static int calculate_function_super_callbacks(void) {
  const uint32_t* src = (const void*)kallsyms_lookup_name_by_suffix("generic_shutdown_super");
  if (!src)
    return -ENOENT;
  int rc = nm_find_super_lifecycle(src);
  if (rc)
    return rc;
  nm_log_info("layout: super drop/evict=%d/%d\n", struct_offset.sop_drop_inode, struct_offset.sop_evict_inode);
  return 0;
}
