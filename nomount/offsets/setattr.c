/* SPDX-License-Identifier: GPL-2.0-or-later */
// 源锁锚点：固定前缀内证明 entry dentry→inode→ADD→成对helper。
// 只处理前向分支；合流取来源交集，未知写寄存器指令和回边均拒绝。
struct nm_inode_lock_flow {
  uint32_t dentry, inode;
  int phase;
  bool reached, branch;
};

static int nm_inode_lock_merge(struct nm_inode_lock_flow* to, struct nm_inode_lock_flow from, bool branch) {
  if (to->reached) {
    if (to->phase != from.phase)
      return -EINVAL;
    to->dentry &= from.dentry;
    to->inode &= from.inode;
  } else {
    to->dentry = from.dentry;
    to->inode = from.inode;
    to->phase = from.phase;
    to->reached = true;
  }
  to->branch |= branch;
  return 0;
}

// 仅归一化核心代码区内的 BTI C + 单条直接B；不追未知veneer。
static uintptr_t nm_inode_lock_body(uintptr_t at, uintptr_t start, uintptr_t end) {
  if (!at || at % 4 || !start || end <= start || end - start < 8 || at < start || at > end - 8)
    return 0;
  const uint32_t* src = (const void*)at;
  unsigned int i = inst_is_bti_c(src[0]) ? 1 : 0;
  if (inst_is_b(src[i])) {
    at += i * 4 + inst_get_b_label(src[i]);
    if (at % 4 || at < start || at > end - 8)
      return 0;
    const uint32_t* body = (const void*)at;
    if (inst_is_b(body[0]) || (inst_is_bti_c(body[0]) && inst_is_b(body[1])))
      return 0;
  }
  return at;
}

static int nm_find_inode_lock(const uint32_t* src, unsigned int count, int dentry_arg, const uintptr_t helpers[4],
                              uintptr_t start, uintptr_t end, int* kind) {
  if (!src || !count || count > 43 || dentry_arg < 0 || dentry_arg > 1)
    return -EINVAL;
  struct nm_inode_lock_flow flow[44];
  memset(flow, 0, sizeof(flow));
  flow[0] = (struct nm_inode_lock_flow){.dentry = 1U << dentry_arg, .reached = true};
  int offset = -1, selected = -1, calls = 0;
  for (unsigned int i = 0; i < count; i++) {
    if (!flow[i].reached)
      continue;
    struct nm_inode_lock_flow next = flow[i];
    uint32_t inst = src[i], written = 0, dent = 0, inode = 0;
    int rd = -1, delta = 0;
    bool branch = true, conditional = true;
    if (inst_is_b(inst)) {
      delta = inst_get_b_label(inst);
      conditional = false;
    } else if (inst_is_b_cond(inst))
      delta = inst_get_b_cond_label(inst);
    else if (inst_is_cbz(inst))
      delta = inst_get_cbz_label(inst);
    else if (inst_is_cbnz(inst))
      delta = inst_get_cbnz_label(inst);
    else if (inst_is_tbz(inst))
      delta = inst_get_tbz_label(inst);
    else if (inst_is_tbnz(inst))
      delta = inst_get_tbnz_label(inst);
    else
      branch = false;
    if (branch) {
      if (delta <= 0 || delta % 4)
        return -EOPNOTSUPP;
      unsigned int target = i + delta / 4;
      if (target < count && nm_inode_lock_merge(&flow[target], next, true))
        return -EINVAL;
      if (!conditional)
        continue;
    } else if (inst_is_bl(inst)) {
      uintptr_t target = nm_inode_lock_body((uintptr_t)&src[i] + inst_get_bl_label(inst), start, end);
      if (!target)
        return -EOPNOTSUPP;
      for (int h = 0; h < 4; h++) {
        if (!helpers[h] || target != helpers[h])
          continue;
        // 入参只接受紧邻ADD；跳入BL会绕过定义，必须拒绝。
        if (!i || flow[i].branch || !inst_is_add_imm(src[i - 1]) || !inst_get_add_imm_sf(src[i - 1])
            || inst_get_add_imm_sh(src[i - 1]) || inst_get_add_imm_rd(src[i - 1]) != 0
            || !(flow[i - 1].inode & (1U << inst_get_add_imm_rn(src[i - 1]))))
          return -EOPNOTSUPP;
        int value = inst_get_add_imm_imm(src[i - 1]);
        if (value < 0 || value > 0x7fff || value % 8 || (offset >= 0 && offset != value)
            || (selected >= 0 && selected != h / 2) || next.phase != (h % 2))
          return -EINVAL;
        offset = value;
        selected = h / 2;
        next.phase++;
        calls++;
      }
      written = 0x4007ffffU;  // AAPCS64：x0..x18、LR不跨调用保留。
    } else if (inst_is_mov_reg(inst)) {
      rd = inst_get_mov_reg_rd(inst);
      int rm = inst_get_mov_reg_rm(inst);
      if (inst_get_mov_reg_sf(inst) && rm != 31) {
        dent = (next.dentry >> rm) & 1U;
        inode = (next.inode >> rm) & 1U;
      }
    } else if (inst_is_ldr_imm(inst) && !bit(inst, 26) && inst_get_ldr_imm_opc(inst) == 1) {
      rd = inst_get_ldr_imm_rt(inst);
      int rn = inst_get_ldr_imm_rn(inst);
      inode = inst_get_ldr_imm_size(inst) == 3 && rn != 31 && (next.dentry & (1U << rn))
              && inst_get_ldr_imm_imm(inst) == offsetof(struct nm_dentry_head, d_inode);
    } else if (inst_is_str_imm(inst)) {
      // 无写回，不改变GP来源。
    } else if (inst_is_str_imm9(inst)) {
      if (inst_get_str_imm9_mode(inst) & 1)
        written = 1U << inst_get_str_imm9_rn(inst);
    } else if (inst_is_stp(inst)) {
      if (inst_get_stp_mode(inst) == 1 || inst_get_stp_mode(inst) == 3)
        written = 1U << inst_get_stp_rn(inst);
    } else if (inst_is_add_imm(inst) || inst_is_sub_imm(inst) || inst_is_orr_imm(inst) || inst_is_adrp(inst)
               || inst_is_movz_imm(inst) || inst_is_orr_reg(inst)) {
      // 这些指令的目的寄存器均在低5位；只MOV保留对象来源。
      rd = bits32(inst, 4, 0);
    } else if (inst_is_paciasp(inst) || inst_is_bti_c(inst)) {
      written = 1U << 30;
    } else {
      return -EOPNOTSUPP;
    }
    if (rd >= 0) {
      written |= 1U << rd;
      next.dentry = (next.dentry & ~written) | (dent << rd);
      next.inode = (next.inode & ~written) | (inode << rd);
    } else {
      next.dentry &= ~written;
      next.inode &= ~written;
    }
    next.dentry &= 0x7fffffffU;
    next.inode &= 0x7fffffffU;
    if (nm_inode_lock_merge(&flow[i + 1], next, false))
      return -EINVAL;
  }
  if (calls != 2 || selected < 0)
    return -ENOENT;
  *kind = selected + 1;
  return offset;
}

static int calculate_function_setattr(struct nm_setattr_layout* layout, int slot) {
  // 当前前缀只确认plain/Android dentry入口；mapped接口由BTF确认。
  if (struct_offset.getattr_context_kind || (struct_offset.permission_abi != 0 && struct_offset.permission_abi != 1))
    return -EOPNOTSUPP;
  uintptr_t start = kallsyms_lookup_name("_stext"), end = kallsyms_lookup_name("_etext");
  const char* names[] = {"down_write", "up_write", "mutex_lock", "mutex_unlock"};
  uintptr_t helpers[4];
  for (unsigned int i = 0; i < 4; i++)
    helpers[i] = nm_inode_lock_body(kallsyms_lookup_name_by_suffix(names[i]), start, end);
  for (unsigned int i = 0; i < 4; i++)
    for (unsigned int j = i + 1; j < 4; j++)
      if (helpers[i] && helpers[i] == helpers[j])
        return -EINVAL;
  const char* sources[] = {"vfs_setxattr", "vfs_removexattr", "do_truncate2"};
  // removexattr的已确认解锁最晚位于索引28，必须包含该BL而非仅含前置ADD。
  const unsigned int windows[] = {36, 29, 43};
  uintptr_t bodies[3] = {0};
  int offset = -1, kind = 0, found = 0;
  for (unsigned int i = 0; i < 3; i++) {
    uintptr_t at = kallsyms_lookup_name_by_suffix(sources[i]);
    if (!at)
      continue;
    at = nm_inode_lock_body(at, start, end);
    if (!at || end - at < windows[i] * 4)
      return -EOPNOTSUPP;
    for (unsigned int j = 0; j < i; j++)
      if (bodies[j] == at)
        return -EINVAL;  // 同一函数体别名不能算第二个来源。
    bodies[i] = at;
    int current_kind = 0;
    int current = nm_find_inode_lock((const void*)at, windows[i], i == 2 ? 1 : 0, helpers, start, end, &current_kind);
    nm_log_info("layout: inode lock source=%s offset=%d kind=%d\n", sources[i], current, current_kind);
    if (current < 0)
      return current;
    if (offset >= 0 && (offset != current || kind != current_kind))
      return -EINVAL;
    offset = current;
    kind = current_kind;
    found++;
  }
  if (found < 2 || !helpers[(kind - 1) * 2] || !helpers[(kind - 1) * 2 + 1])
    return -ENOENT;
  *layout = (struct nm_setattr_layout){offset, kind, slot, 0};
  return 0;
}
