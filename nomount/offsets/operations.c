/* SPDX-License-Identifier: GPL-2.0-or-later */
static bool nm_forward_null(uint32_t inst, int reg) {
  return inst_is_cbz(inst) && inst_get_cbz_sf(inst) && inst_get_cbz_rt(inst) == reg && inst_get_cbz_label(inst) > 4;
}

static int nm_sub_from(uint32_t inst, int rd, int rn) {
  if (!inst_is_sub_imm(inst) || !inst_get_sub_imm_sf(inst) || inst_get_sub_imm_rd(inst) != rd
      || inst_get_sub_imm_rn(inst) != rn || inst_get_sub_imm_imm(inst) <= 0 || inst_get_sub_imm_imm(inst) > 0x7fff)
    return -EOPNOTSUPP;
  return inst_get_sub_imm_imm(inst);
}

// set_posix_acl的11／13条前缀：从原始inode取得i_op，再检查set_acl非空。
static int nm_find_set_acl(const uint32_t* src) {
  unsigned int at;
  int base, callback;
  if (nm_move(src[1], 3, 0)) {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[2]) || !nm_rule_entry_save(src[3])
        || !nm_rule_entry_save(src[4]) || !nm_load_at(src[5], 0, 0, struct_offset.inode_superblock)
        || !nm_load(src[6], 3, 0) || inst_get_ldr_imm_rt(src[6]) != 4 || !inst_is_movn_imm(src[7])
        || inst_get_movn_imm_sf(src[7]) || inst_get_movn_imm_rd(src[7]) != 0 || inst_get_movn_imm_hw(src[7])
        || inst_get_movn_imm_imm16(src[7]) != 94 || !inst_is_tbz(src[8]) || inst_get_tbz_rt(src[8]) != 4
        || inst_get_tbz_bit(src[8]) != 16 || inst_get_tbz_label(src[8]) <= 16
        || !nm_load_at(src[9], 0, 3, struct_offset.inode_superblock - 8) || src[11] != src[7])
      return -EOPNOTSUPP;
    at = 10;
    base = 0;
    callback = 4;
    if (!nm_forward_null(src[12], callback))
      return -EOPNOTSUPP;
  } else {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[1]) || !nm_rule_entry_save(src[2])
        || !nm_rule_entry_save(src[3]) || !nm_rule_entry_save(src[4])
        || !nm_load_at(src[5], 8, 0, struct_offset.inode_superblock) || !nm_load(src[6], 0, 8)
        || inst_get_ldr_imm_rt(src[6]) != 8 || !inst_is_tbz(src[7]) || inst_get_tbz_rt(src[7]) != 8
        || inst_get_tbz_bit(src[7]) != 0 || inst_get_tbz_label(src[7]) <= 12
        || !nm_load_at(src[8], 8, 0, struct_offset.inode_superblock - 8) || !nm_forward_null(src[10], 8))
      return -EOPNOTSUPP;
    at = 9;
    base = callback = 8;
  }
  if (!nm_load(src[at], 3, base) || inst_get_ldr_imm_rt(src[at]) != callback)
    return -EOPNOTSUPP;
  return inst_get_ldr_imm_imm(src[at]);
}

// 旧形态最坏读取27条（含CFI slowpath）；13／17／21仅是特定成功分支的消费长度。
// nr_cached_objects和free_cached_objects连续，后者无需扫描较长的super_cache_scan。
static int nm_find_super_cache(const uint32_t* src) {
  // shrinker入口没有flags前置检查的形态，sb来源及s_op/callback链仍完整核对。
  if (nm_move(src[3], 22, 0) && nm_zero64(src[7], 19)) {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[1]) || !nm_rule_entry_save(src[2])
        || nm_sub_from(src[4], 0, 0) < 0 || !nm_rule_entry_save(src[5]) || !nm_move(src[6], 20, 1)
        || !nm_load_at(src[8], 2, 0, offsetof(struct nm_super_head, s_op)) || !nm_forward_null(src[9], 2)
        || !nm_load(src[10], 3, 2) || inst_get_ldr_imm_rt(src[10]) != 2 || !nm_forward_null(src[11], 2)
        || !inst_is_blr(src[12]) || inst_get_blr_rn(src[12]) != 2)
      return -EOPNOTSUPP;
    return inst_get_ldr_imm_imm(src[10]);
  }
  if (nm_rule_entry_save(src[0])) {
    for (unsigned int i = 0; i < 3; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_move(src[3], 21, 0) || nm_sub_from(src[4], 0, 0) < 0 || !nm_rule_entry_save(src[5])
        || !nm_move(src[6], 20, 1) || !nm_load(src[7], 3, 0) || inst_get_ldr_imm_rt(src[7]) != 2
        || !inst_is_and_imm(src[8]) || !inst_get_and_imm_sf(src[8]) || inst_get_and_imm_rd(src[8]) != 19
        || inst_get_and_imm_rn(src[8]) != 2 || inst_get_and_imm_imm(src[8]) != 0x20000000 || !inst_is_tbz(src[9])
        || inst_get_tbz_rt(src[9]) != 2 || inst_get_tbz_bit(src[9]) != 29 || inst_get_tbz_label(src[9]) <= 28
        || !inst_is_dmb_ishld(src[10]) || !nm_load_at(src[11], 2, 0, offsetof(struct nm_super_head, s_op))
        || !nm_zero64(src[12], 19) || !nm_forward_null(src[13], 2) || !nm_load(src[14], 3, 2)
        || inst_get_ldr_imm_rt(src[14]) != 2 || !nm_forward_null(src[15], 2) || !inst_is_blr(src[16])
        || inst_get_blr_rn(src[16]) != 2)
      return -EOPNOTSUPP;
    return inst_get_ldr_imm_imm(src[14]);
  }
  int flag = nm_sub_from(src[0], 8, 0);
  // 不匹配旧SUB入口时立即拒绝，不能为了判别旧CFI形态预读第21／25条。
  if (flag < 0)
    return -EOPNOTSUPP;
  int ops = nm_sub_from(src[11], 8, 0);
  if (ops < 0)
    return -EOPNOTSUPP;
  bool slowpath = inst_is_movk_imm(src[20]);
  int sb = slowpath ? nm_sub_from(src[24], 0, 19) : nm_sub_from(src[20], 22, 19);
  if (flag < 0 || ops < 0 || sb < 0 || sb - ops != offsetof(struct nm_super_head, s_op) || !nm_load(src[1], 0, 8)
      || inst_get_ldr_imm_rt(src[1]) != 8 || inst_get_ldr_imm_imm(src[1]) || !inst_is_tbnz(src[2])
      || inst_get_tbnz_rt(src[2]) != 8 || inst_get_tbnz_bit(src[2]) != 5 || inst_get_tbnz_label(src[2]) != 12
      || !nm_zero64(src[3], 0) || !inst_is_ret(src[4]) || inst_get_ret_rn(src[4]) != 30 || !nm_rule_entry_save(src[5])
      || !nm_rule_entry_save(src[6]) || !nm_rule_entry_save(src[7]) || !nm_rule_entry_save(src[8])
      || !nm_rule_entry_save(src[9]) || !inst_is_dmb_ishld(src[10]) || !nm_move(src[12], 19, 0)
      || !nm_load_at(src[13], 8, 8, 0) || !nm_move(src[14], 20, 1) || !nm_forward_null(src[15], 8)
      || !nm_load(src[16], 3, 8) || inst_get_ldr_imm_rt(src[16]) != 21 || !nm_forward_null(src[17], 21)
      || !inst_is_movz_imm(src[18]) || !inst_get_movz_imm_sf(src[18]) || inst_get_movz_imm_rd(src[18]) != 0
      || !nm_move(src[19], 1, 21))
    return -EOPNOTSUPP;
  if (slowpath) {
    if (inst_get_movz_imm_hw(src[18]))
      return -EOPNOTSUPP;
    for (unsigned int i = 20; i < 23; i++) {
      if (!inst_is_movk_imm(src[i]) || !inst_get_movk_imm_sf(src[i]) || inst_get_movk_imm_rd(src[i]) != 0
          || inst_get_movk_imm_hw(src[i]) != i - 19)
        return -EOPNOTSUPP;
    }
    uintptr_t cfi = kallsyms_lookup_name_by_suffix("__cfi_slowpath");
    if (!cfi || !inst_is_bl(src[23]) || (uintptr_t)&src[23] + inst_get_bl_label(src[23]) != cfi
        || !nm_move(src[25], 1, 20) || !inst_is_blr(src[26]) || inst_get_blr_rn(src[26]) != 21)
      return -EOPNOTSUPP;
  }
  return inst_get_ldr_imm_imm(src[16]);
}

static int nm_find_set_acl_vfs(const uint32_t* src) {
  int old = nm_find_set_acl(src);
  if (old >= 0 || old == -EINVAL)
    return old;
  unsigned p = 0;
  while (p < 9 && nm_vfs_frame_save(src[p])) p++;
  int reg = inst_get_ldr_imm_rt(src[p]);
  bool gcc = reg == 3;
  if ((p != 4 && p != 5 && p != 9) || (reg != 3 && reg != 8)
      || !nm_load_at(src[p], reg, 0, struct_offset.inode_superblock) || !nm_load(src[p + 1], gcc ? 3 : 0, reg)
      || inst_get_ldr_imm_rt(src[p + 1]) != reg
      || inst_get_ldr_imm_imm(src[p + 1]) != (offsetof(struct nm_super_head, s_flags) + (gcc ? 0 : 2))
      || !inst_is_tbz(src[p + 2]) || inst_get_tbz_rt(src[p + 2]) != reg
      || inst_get_tbz_bit(src[p + 2]) != (gcc ? 16 : 0) || inst_get_tbz_label(src[p + 2]) <= 16
      || !nm_load_at(src[p + 3], reg, 0, struct_offset.inode_superblock - 8))
    return -EOPNOTSUPP;
  unsigned load = p + 4;
  if (!gcc) {
    if (!nm_move(src[load], 20, 0))
      return -EOPNOTSUPP;
    load++;
  }
  if (!nm_load(src[load], 3, reg) || inst_get_ldr_imm_rt(src[load]) != reg || !nm_forward_null(src[load + 1], reg))
    return -EOPNOTSUPP;
  return inst_get_ldr_imm_imm(src[load]);
}

static int nm_find_super_cache_vfs(const uint32_t* src) {
  int old = nm_find_super_cache(src);
  if (old >= 0 || old == -EINVAL)
    return old;
  if (inst_is_paciasp(src[0]))
    src++;
  if (nm_sub_from(src[1], 4, 0) > 0) {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[2]) || !nm_rule_entry_save(src[3])
        || !nm_rule_entry_save(src[4]) || !nm_move(src[5], 20, 1)
        || !nm_load_at(src[6], 3, 4, offsetof(struct nm_super_head, s_flags)) || !inst_is_and_imm(src[7])
        || !inst_get_and_imm_sf(src[7]) || inst_get_and_imm_rd(src[7]) != 2 || inst_get_and_imm_rn(src[7]) != 3
        || inst_get_and_imm_imm(src[7]) != 0x20000000 || !inst_is_tbz(src[8]) || inst_get_tbz_rt(src[8]) != 3
        || inst_get_tbz_bit(src[8]) != 29 || inst_get_tbz_label(src[8]) <= 32 || !nm_move(src[9], 21, 0)
        || !inst_is_dmb_ishld(src[10]) || !nm_load_at(src[11], 0, 4, offsetof(struct nm_super_head, s_op))
        || !nm_forward_null(src[12], 0) || !nm_load(src[13], 3, 0) || inst_get_ldr_imm_rt(src[13]) != 2
        || !nm_forward_null(src[14], 2) || !nm_move(src[15], 0, 4) || !inst_is_blr(src[16])
        || inst_get_blr_rn(src[16]) != 2)
      return -EOPNOTSUPP;
    return inst_get_ldr_imm_imm(src[13]);
  }
  unsigned p = 0;
  while (p < 5 && nm_vfs_frame_save(src[p])) p++;
  int flag = nm_sub_from(src[p], 8, 0), sb = nm_sub_from(src[p + 5], 20, 0);
  if ((p != 4 && p != 5) || flag <= 0 || sb - flag != offsetof(struct nm_super_head, s_flags) + 3
      || !nm_load(src[p + 1], 0, 8) || inst_get_ldr_imm_rt(src[p + 1]) != 8 || inst_get_ldr_imm_imm(src[p + 1])
      || !inst_is_tbnz(src[p + 2]) || inst_get_tbnz_rt(src[p + 2]) != 8 || inst_get_tbnz_bit(src[p + 2]) != 5
      || inst_get_tbnz_label(src[p + 2]) != 12 || !nm_zero64(src[p + 3], 0) || !inst_is_b(src[p + 4])
      || inst_get_b_label(src[p + 4]) <= 64 || !inst_is_dmb_ishld(src[p + 6]))
    return -EOPNOTSUPP;
  bool moved = nm_move(src[p + 7], 19, 1);
  if (moved ? !nm_load_at(src[p + 8], 8, 20, offsetof(struct nm_super_head, s_op))
            : (!nm_load_at(src[p + 7], 8, 20, offsetof(struct nm_super_head, s_op)) || !nm_move(src[p + 8], 19, 1)))
    return -EOPNOTSUPP;
  int cb = inst_get_ldr_imm_rt(src[p + 10]);
  if (!nm_forward_null(src[p + 9], 8) || !nm_load(src[p + 10], 3, 8) || (cb != 8 && cb != 21)
      || !nm_forward_null(src[p + 11], cb))
    return -EOPNOTSUPP;
  unsigned call = p + 12;
  if (cb == 21) {
    if (!inst_is_movz_imm(src[call]) || !inst_get_movz_imm_sf(src[call]) || inst_get_movz_imm_rd(src[call])
        || inst_get_movz_imm_hw(src[call]))
      return -EOPNOTSUPP;
    for (unsigned j = 1; j < 4; j++)
      if (!inst_is_movk_imm(src[call + j]) || !inst_get_movk_imm_sf(src[call + j])
          || inst_get_movk_imm_rd(src[call + j]) || inst_get_movk_imm_hw(src[call + j]) != j)
        return -EOPNOTSUPP;
    if (!nm_move(src[call + 4], 1, 21) || !inst_is_bl(src[call + 5])
        || (uintptr_t)&src[call + 5] + inst_get_bl_label(src[call + 5])
               != kallsyms_lookup_name_by_suffix("__cfi_slowpath"))
      return -EOPNOTSUPP;
    call += 6;
  } else if (inst_is_adrp(src[call])) {
    if (!nm_cfi_gate_stride(&src[call], 8, 9, 12))
      return -EOPNOTSUPP;
    call += 6;
  }
  if (!nm_move(src[call], 0, 20) || !nm_move(src[call + 1], 1, 19) || !inst_is_blr(src[call + 2])
      || inst_get_blr_rn(src[call + 2]) != cb || inst_get_cbz_label(src[p + 9]) <= (int)(call + 2 - p - 9) * 4
      || inst_get_cbz_label(src[p + 11]) <= (int)(call + 2 - p - 11) * 4)
    return -EOPNOTSUPP;
  return inst_get_ldr_imm_imm(src[p + 10]);
}

// list_lru_count_node在首5条（PAC为7条）按真正的node数组步长取最后nr_items。
// 已核对node的自然尾部止于48字节，唯一额外对齐来自SMP_CACHE_BYTES；只接64/128。
static int nm_find_operation_alignment(const uint32_t* src) {
  bool pac = inst_is_paciasp(src[0]);
  if (pac)
    src++;
  int shift, base;
  if (nm_load_at(src[0], 0, 0, 0)) {
    if (!inst_is_sbfm(src[1]) || !inst_get_sbfm_sf(src[1]) || !inst_get_sbfm_n(src[1]) || inst_get_sbfm_rd(src[1]) != 1
        || inst_get_sbfm_rn(src[1]) != 1 || inst_get_sbfm_imms(src[1]) != 31 || !inst_is_add_reg(src[2])
        || !inst_get_add_reg_sf(src[2]) || inst_get_add_reg_rd(src[2]) != 1 || inst_get_add_reg_rn(src[2])
        || inst_get_add_reg_rm(src[2]) != 1 || inst_get_add_reg_shift(src[2]) || inst_get_add_reg_imm6(src[2]))
      return -EOPNOTSUPP;
    shift = 64 - inst_get_sbfm_immr(src[1]);
    base = 1;
  } else {
    if (!nm_load_at(src[0], 8, 0, 0) || !inst_is_sbfm(src[1]) || !inst_get_sbfm_sf(src[1]) || !inst_get_sbfm_n(src[1])
        || inst_get_sbfm_rd(src[1]) != 9 || inst_get_sbfm_rn(src[1]) != 1 || inst_get_sbfm_immr(src[1])
        || inst_get_sbfm_imms(src[1]) != 31 || !inst_is_add_reg(src[2]) || !inst_get_add_reg_sf(src[2])
        || inst_get_add_reg_rd(src[2]) != 8 || inst_get_add_reg_rn(src[2]) != 8 || inst_get_add_reg_rm(src[2]) != 9
        || inst_get_add_reg_shift(src[2]))
      return -EOPNOTSUPP;
    shift = inst_get_add_reg_imm6(src[2]);
    base = 8;
  }
  if ((shift != 6 && shift != 7) || !nm_load_at(src[3], 0, base, offsetof(struct nm_list_lru_node_members, nr_items))
      || (pac && !inst_is_autiasp(src[4])) || !inst_is_ret(src[pac ? 5 : 4]) || inst_get_ret_rn(src[pac ? 5 : 4]) != 30)
    return -EOPNOTSUPP;
  return 1U << shift;
}

static int nm_find_dentry_canonical(const uintptr_t* table, uintptr_t callback, uintptr_t start, uintptr_t end) {
  if (!table || !callback)
    return -ENOENT;
  int found = -ENOENT;
  for (unsigned int slot = 0; slot < NM_DENTRY_TAIL_PROBE_SIZE / sizeof(void*); slot++) {
    if (!nm_code_matches(table[slot], callback, start, end))
      continue;
    if (found >= 0)
      return -EINVAL;
    found = slot * sizeof(void*);
  }
  return found;
}

// d_set_d_op逐项确认所有前置DCACHE_OP标志，再取DCACHE_OP_REAL的加载槽；最长47条。
static int nm_find_dentry_real(const uint32_t* src) {
  bool pac = inst_is_paciasp(src[0]);
  if (pac)
    src++;
  bool gcc = nm_load_at(src[0], 2, 0, struct_offset.dentry_ops);
  int flag = gcc ? 2 : 8, mask = gcc ? 3 : 9;
  if (!nm_load_at(src[0], flag, 0, struct_offset.dentry_ops) || !inst_is_cbnz(src[1]) || !inst_get_cbnz_sf(src[1])
      || inst_get_cbnz_rt(src[1]) != flag || inst_get_cbnz_label(src[1]) <= 160 || !nm_load(src[2], 2, 0)
      || inst_get_ldr_imm_rt(src[2]) != flag || inst_get_ldr_imm_imm(src[2]) || !nm_movz_value(src[3], 0, mask, 0x80f)
      || !inst_is_movk_imm(src[4]) || inst_get_movk_imm_sf(src[4]) || inst_get_movk_imm_rd(src[4]) != mask
      || inst_get_movk_imm_hw(src[4]) != 1 || inst_get_movk_imm_imm16(src[4]) != 0x400 || !inst_is_ands_reg(src[5])
      || inst_get_ands_reg_sf(src[5]) || inst_get_ands_reg_rd(src[5]) != 31 || inst_get_ands_reg_rn(src[5]) != flag
      || inst_get_ands_reg_rm(src[5]) != mask || inst_get_ands_reg_shift(src[5]) || inst_get_ands_reg_imm6(src[5])
      || !inst_is_b_cond(src[6]) || inst_get_b_cond_cond(src[6]) != 1 || inst_get_b_cond_label(src[6]) <= 144
      || !nm_store_at(src[7], 3, 1, 0, struct_offset.dentry_ops) || !nm_forward_null(src[8], 1))
    return -EOPNOTSUPP;
  const int slots[] = {
      offsetof(struct nm_dentry_control_ops, d_hash),       offsetof(struct nm_dentry_control_ops, d_compare),
      offsetof(struct nm_dentry_control_ops, d_revalidate), offsetof(struct nm_dentry_control_ops, d_weak_revalidate),
      offsetof(struct nm_dentry_control_ops, d_delete),     -1};
  const unsigned flags[] = {1, 2, 4, 0x800, 8, 0x10, 0x4000000};
  unsigned at = 9;
  int real = -1;
  for (unsigned j = 0; j < 7; j++) {
    if (!nm_load(src[at], 3, 1))
      return -EOPNOTSUPP;
    int cb = inst_get_ldr_imm_rt(src[at]), slot = inst_get_ldr_imm_imm(src[at]);
    if (j < 6
        && slot
               != (j == 5 ? struct_offset.dop_release + (int)offsetof(struct nm_dentry_release_prune, d_prune)
                          : slots[j]))
      return -EOPNOTSUPP;
    if (j == 6)
      real = slot;
    if (!nm_forward_null(src[at + 1], cb))
      return -EOPNOTSUPP;
    unsigned branch = at + 1;
    at += 2;
    if (!(gcc && j == 0)) {
      if (!nm_load(src[at], 2, 0) || inst_get_ldr_imm_imm(src[at]))
        return -EOPNOTSUPP;
      flag = inst_get_ldr_imm_rt(src[at++]);
    }
    if (!inst_is_orr_imm(src[at]) || inst_get_orr_imm_sf(src[at]) || inst_get_orr_imm_rd(src[at]) != flag
        || inst_get_orr_imm_rn(src[at]) != flag || inst_get_orr_imm_imm(src[at]) != flags[j]
        || !nm_store_at(src[at + 1], 2, flag, 0, 0))
      return -EOPNOTSUPP;
    at += 2;
    if (inst_get_cbz_label(src[branch]) != (int)(at - branch) * 4)
      return -EOPNOTSUPP;
  }
  if (inst_get_cbz_label(src[8]) != (int)(at - 8) * 4 || (pac && !inst_is_autiasp(src[at]))
      || !inst_is_ret(src[at + pac]) || inst_get_ret_rn(src[at + pac]) != 30 || real < 0 || real % 8)
    return -EOPNOTSUPP;
  return real;
}

static int nm_tail_extent(int offset, unsigned int span, unsigned int alignment) {
  if (offset < 0 || offset % 8 || !span || span > 4096 || offset > 4096 - span)
    return -EINVAL;
  unsigned int size = ((unsigned int)offset + span + alignment - 1) & ~(alignment - 1);
  return size <= 4096 ? (int)size : -EINVAL;
}

// 同一表内的成员几何匹配已核对的完整声明契约；片段本身不加64字节强制对齐。
// 未使用的厂商追加尾部不会改变这些访存；其支持边界和AUD-001仍需独立审计。
static int nm_set_operation_extents(int acl, int cache, int canonical) {
  if (struct_offset.sop_evict_inode != struct_offset.sop_drop_inode + 8)
    return -EOPNOTSUPP;
  unsigned int inode_span, super_span, dentry_span;
  if (acl - struct_offset.iop_getattr == offsetof(struct nm_inode_acl_tail, set_acl)
      && cache - struct_offset.sop_drop_inode == offsetof(struct nm_super_context_tail, reporting.cache)
      && canonical - struct_offset.dop_release == offsetof(struct nm_dentry_canonical_tail, canonical_path)
      && struct_offset.dop_init == sizeof(struct nm_dentry_control_ops)
      && struct_offset.dop_release == struct_offset.dop_init + sizeof(void*)) {
    inode_span = sizeof(struct nm_inode_acl_tail);
    super_span = sizeof(struct nm_super_context_tail);
    dentry_span = sizeof(struct nm_dentry_canonical_tail);
  } else if (acl - struct_offset.iop_getattr == offsetof(struct nm_inode_xattr_acl_tail, set_acl)
             && cache - struct_offset.sop_drop_inode == offsetof(struct nm_super_mount_tail, reporting.cache)
             && canonical - struct_offset.dop_release == offsetof(struct nm_dentry_select_tail, canonical_path)
             && struct_offset.dop_init == -1 && struct_offset.dop_release == sizeof(struct nm_dentry_control_ops)) {
    inode_span = sizeof(struct nm_inode_xattr_acl_tail);
    super_span = sizeof(struct nm_super_mount_tail);
    dentry_span = sizeof(struct nm_dentry_select_tail);
  } else {
    return -EOPNOTSUPP;
  }
  int inode = nm_tail_extent(struct_offset.iop_getattr, inode_span, 64);
  int super = nm_tail_extent(struct_offset.sop_drop_inode, super_span, 8);
  int dentry = nm_tail_extent(struct_offset.dop_release, dentry_span, 64);
  if (inode < 0 || super < 0 || dentry < 0)
    return -EINVAL;
  struct_offset.inode_ops_size = inode;
  struct_offset.super_ops_size = super;
  struct_offset.dentry_ops_size = dentry;
  return 0;
}

// d_real只用于无sdcardfs路径。整套契约与原canonical路径分开，禁止跨声明拼接。
// 该几何只覆盖已离线核对的声明，不能证明未知厂商没有额外尾部（AUD-001）。
static int nm_set_operation_extents_real(int acl, int cache, int real) {
  struct nm_operation_geometry {
    int acl_from_getattr;
    int cache_from_drop;
    int real_from_release;
    int init;
    int release;
    int evict_from_drop;
  } actual = {acl - struct_offset.iop_getattr,  cache - struct_offset.sop_drop_inode,
              real - struct_offset.dop_release, struct_offset.dop_init,
              struct_offset.dop_release,        struct_offset.sop_evict_inode - struct_offset.sop_drop_inode},
    expected = {offsetof(struct nm_inode_acl_tail, set_acl),
                offsetof(struct nm_super_context_no_umount_end_tail, reporting.cache),
                offsetof(struct nm_dentry_real_reserved_tail, real),
                sizeof(struct nm_dentry_control_ops),
                sizeof(struct nm_dentry_control_ops) + sizeof(void*),
                sizeof(void*)};
  if (acl < 0 || cache < 0 || real < 0 || actual.acl_from_getattr != expected.acl_from_getattr
      || actual.cache_from_drop != expected.cache_from_drop || actual.real_from_release != expected.real_from_release
      || actual.init != expected.init || actual.release != expected.release
      || actual.evict_from_drop != expected.evict_from_drop)
    return -EOPNOTSUPP;
  int inode = nm_tail_extent(struct_offset.iop_getattr, sizeof(struct nm_inode_acl_tail), 64);
  int super = nm_tail_extent(struct_offset.sop_drop_inode, sizeof(struct nm_super_context_no_umount_end_tail), 8);
  int dentry = nm_tail_extent(struct_offset.dop_release, sizeof(struct nm_dentry_real_reserved_tail), 64);
  if (inode < 0 || super < 0 || dentry < 0)
    return -EINVAL;
  struct_offset.inode_ops_size = inode;
  struct_offset.super_ops_size = super;
  struct_offset.dentry_ops_size = dentry;
  return 0;
}

static int calculate_function_operation_sizes(void) {
  nm_operation_anchor = NM_OPERATION_ANCHOR_NONE;
  const uint32_t* acl = (const void*)kallsyms_lookup_name_by_suffix("set_posix_acl");
  const uint32_t* count = (const void*)kallsyms_lookup_name_by_suffix("super_cache_count");
  const uintptr_t* dops = (const void*)kallsyms_lookup_name_by_suffix("sdcardfs_ci_dops");
  uintptr_t canonical = kallsyms_lookup_name_by_suffix("sdcardfs_canonical_path");
  if (!acl || !count || (!!dops != !!canonical))
    return -ENOENT;
  const uint32_t* real = NULL;
  if (!dops && !canonical) {
    real = (const void*)kallsyms_lookup_name_by_suffix("d_set_d_op");
    if (!real)
      return -ENOENT;
  }
  // 只调用字段探测，不调用要求完整尺寸的公共校验器，避免准备阶段循环依赖。
  int rc = calculate_function_inode_callbacks();
  if (!rc)
    rc = calculate_function_super_callbacks();
  if (!rc)
    rc = calculate_function_directory_offsets();
  if (!rc)
    rc = calculate_function_directory_callbacks();
  if (rc)
    return rc;
  int last_acl = nm_find_set_acl_vfs(acl);
  int last_cache = nm_find_super_cache_vfs(count);
  if (last_acl < 0 || last_cache < 0)
    return last_acl < 0 ? last_acl : last_cache;
  // 新VFS形态还需原生node步长确认64字节类型对齐，不能将128字节目标套入旧尾部。
  // 旧识别器已支持的声明保持原入口契约，不增加新的符号前提。
  if (nm_find_set_acl(acl) < 0 || nm_find_super_cache(count) < 0) {
    const uint32_t* alignment = (const void*)kallsyms_lookup_name_by_suffix("list_lru_count_node");
    if (!alignment)
      return -ENOENT;
    if (nm_find_operation_alignment(alignment) != 64)
      return -EOPNOTSUPP;
  }
  if (dops) {
    nm_operation_anchor = NM_OPERATION_ANCHOR_SDCARDFS;
    nm_log_info("layout: operation anchor=sdcardfs\n");
    int last_canonical =
        nm_find_dentry_canonical(dops, canonical, kallsyms_lookup_name("_stext"), kallsyms_lookup_name("_etext"));
    if (last_canonical < 0)
      return last_canonical;
    rc = nm_set_operation_extents(last_acl, last_cache, last_canonical);
  } else {
    nm_operation_anchor = NM_OPERATION_ANCHOR_D_REAL;
    nm_log_info("layout: operation anchor=d_set_d_op\n");
    int last_real = nm_find_dentry_real(real);
    if (last_real < 0)
      return last_real;
    rc = nm_set_operation_extents_real(last_acl, last_cache, last_real);
  }
  if (!rc)
    nm_log_info("layout: operation extents inode/super/dentry=%d/%d/%d\n", struct_offset.inode_ops_size,
                struct_offset.super_ops_size, struct_offset.dentry_ops_size);
  return rc;
}
