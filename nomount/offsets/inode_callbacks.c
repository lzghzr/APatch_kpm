/* SPDX-License-Identifier: GPL-2.0-or-later */
static bool nm_cfi_gate(const uint32_t* src, int callback, int scratch, int skip_call) {
  // CFI 区间检查有两种 SUB 操作数次序；输入仍须恰为回调和区间锚点。
  return inst_is_adrp(src[0]) && inst_get_adrp_rd(src[0]) == scratch && inst_is_add_imm(src[1])
         && inst_get_add_imm_sf(src[1]) && inst_get_add_imm_rn(src[1]) == scratch
         && inst_get_add_imm_rd(src[1]) == scratch && inst_is_sub_reg(src[2]) && inst_get_sub_reg_sf(src[2])
         && inst_get_sub_reg_rd(src[2]) == scratch
         && ((inst_get_sub_reg_rn(src[2]) == callback && inst_get_sub_reg_rm(src[2]) == scratch)
             || (inst_get_sub_reg_rn(src[2]) == scratch && inst_get_sub_reg_rm(src[2]) == callback))
         && !inst_get_sub_reg_shift(src[2]) && !inst_get_sub_reg_imm6(src[2]) && inst_is_extr(src[3])
         && inst_get_extr_sf(src[3]) && inst_get_extr_n(src[3]) && inst_get_extr_rd(src[3]) == scratch
         && inst_get_extr_rn(src[3]) == scratch && inst_get_extr_rm(src[3]) == scratch
         && inst_get_extr_imm6(src[3]) == 2 && inst_is_subs_imm(src[4]) && inst_get_subs_imm_sf(src[4])
         && inst_get_subs_imm_rd(src[4]) == 31 && inst_get_subs_imm_rn(src[4]) == scratch
         && inst_get_subs_imm_imm(src[4]) > 0 && inst_is_b_cond(src[5]) && inst_get_b_cond_cond(src[5]) == 2
         && inst_get_b_cond_label(src[5]) > skip_call;
}

// 这里只归一化已证CFI检查的旋转步长；局部副本只做字段关系检查，不解引用PC相对地址。
static bool nm_cfi_gate_stride(const uint32_t* src, int callback, int scratch, int skip_call) {
  if (!inst_is_extr(src[3]) || (inst_get_extr_imm6(src[3]) != 2 && inst_get_extr_imm6(src[3]) != 3))
    return false;
  uint32_t gate[6];
  for (unsigned i = 0; i < 6; i++) gate[i] = src[i];
  gate[3] = (gate[3] & ~(63U << 10)) | (2U << 10);
  return nm_cfi_gate(gate, callback, scratch, skip_call);
}

static bool nm_movz_value(uint32_t inst, int sf, int rd, unsigned value) {
  return inst_is_movz_imm(inst) && inst_get_movz_imm_sf(inst) == sf && inst_get_movz_imm_rd(inst) == rd
         && !inst_get_movz_imm_hw(inst) && inst_get_movz_imm_imm16(inst) == value;
}

// generic_drop_inode 在两个目标均内联；ext4 回调入口先检查 nlink，再检查 hlist.pprev。
static int nm_find_inode_hash(const uint32_t* src) {
  unsigned int i = 0;
  while (i < 8
         && (nm_vfs_frame_save(src[i])
             || (inst_is_movz_imm(src[i]) && !inst_get_movz_imm_sf(src[i])
                 && (inst_get_movz_imm_rd(src[i]) == 21 || inst_get_movz_imm_rd(src[i]) == 20)
                 && !inst_get_movz_imm_hw(src[i]) && inst_get_movz_imm_imm16(src[i]) == 1)))
    i++;
  if (i + 3 >= 12 || !nm_load(src[i], 2, 0) || inst_get_ldr_imm_imm(src[i]) != struct_offset.inode_nlink)
    return -EOPNOTSUPP;
  int nlink = inst_get_ldr_imm_rt(src[i++]), base = 0;
  if (nlink == 0 || nlink == 31)
    return -EOPNOTSUPP;
  if (i < 9 && (nm_move(src[i], 19, 0) || nm_move(src[i], 20, 0))) {
    base = inst_get_mov_reg_rd(src[i]);
    if (nlink == base)
      return -EOPNOTSUPP;
    i++;
  }
  if (!inst_is_cbz(src[i]) || inst_get_cbz_sf(src[i]) || inst_get_cbz_rt(src[i]) != nlink
      || inst_get_cbz_label(src[i]) <= 8)
    return -EOPNOTSUPP;
  i++;
  if (!nm_load(src[i], 3, base))
    return -EOPNOTSUPP;
  int pointer = inst_get_ldr_imm_rt(src[i]), offset = inst_get_ldr_imm_imm(src[i]);
  uint32_t test = src[i + 1];
  bool zero =
      inst_is_cbz(test) && inst_get_cbz_sf(test) && inst_get_cbz_rt(test) == pointer && inst_get_cbz_label(test) > 0;
  bool compare = inst_is_subs_reg(test) && inst_get_subs_reg_sf(test) && inst_get_subs_reg_rd(test) == 31
                 && inst_get_subs_reg_rn(test) == pointer && inst_get_subs_reg_rm(test) == 31
                 && !inst_get_subs_reg_shift(test) && !inst_get_subs_reg_imm6(test);
  if ((!zero && !compare) || pointer == 31 || offset < sizeof(struct nm_hlist_node) || offset % 8 || offset > 0x7fff)
    return -EINVAL;
  return offset - offsetof(struct nm_hlist_node, pprev);
}

// 短 simple_getattr 核对回调参数与 generic_fillattr 的两参数调用，止于首个 BL。
static int nm_check_simple_getattr(const uint32_t* src, uintptr_t fill, bool path) {
  unsigned int i = 0;
  while (i < 4 && nm_rule_entry_save(src[i])) i++;
  if (path) {
    if (i + 4 >= 9 || !nm_load_at(src[i], 8, 0, offsetof(struct nm_path, dentry)) || !nm_move(src[i + 1], 20, 1)
        || !nm_load_at(src[i + 2], 19, 8, offsetof(struct nm_dentry_head, d_inode)))
      return -EOPNOTSUPP;
    i += 3;
  } else {
    if (i + 4 >= 9 || !nm_load_at(src[i], 19, 1, offsetof(struct nm_dentry_head, d_inode)) || !nm_move(src[i + 1], 1, 2)
        || !nm_store(src[i + 2], 3, 29) || inst_get_str_imm_rt(src[i + 2]) != 2)
      return -EOPNOTSUPP;
    i += 3;
  }
  if (!nm_move(src[i], 0, 19) || !inst_is_bl(src[i + 1])
      || (uintptr_t)&src[i + 1] + inst_get_bl_label(src[i + 1]) != fill)
    return -EOPNOTSUPP;
  return 0;
}

// 只接两种已核对入口：mount/dentry/stat 为12条，path/stat/mask/flags 为29条。
static int nm_find_getattr_layout_legacy(const uint32_t* src, const uint32_t* simple, uintptr_t fill) {
  bool path = nm_load_at(src[0], 8, 0, offsetof(struct nm_path, dentry));
  int field;
  if (!path) {
    if (!nm_rule_entry_save(src[0]) || !nm_move(src[1], 5, 0) || !nm_move(src[2], 2, 1) || !nm_rule_entry_save(src[3])
        || !nm_load_at(src[4], 4, 0, offsetof(struct nm_path, dentry))
        || !nm_load_at(src[5], 0, 4, offsetof(struct nm_dentry_head, d_inode))
        || !nm_load_at(src[6], 3, 0, struct_offset.inode_superblock - 8) || !nm_load(src[7], 3, 3)
        || inst_get_ldr_imm_rt(src[7]) != 3 || !inst_is_cbz(src[8]) || !inst_get_cbz_sf(src[8])
        || inst_get_cbz_rt(src[8]) != 3 || inst_get_cbz_label(src[8]) <= 12
        || !nm_load_at(src[9], 0, 5, offsetof(struct nm_path, mnt)) || !nm_move(src[10], 1, 4) || !inst_is_blr(src[11])
        || inst_get_blr_rn(src[11]) != 3)
      return -EOPNOTSUPP;
    field = inst_get_ldr_imm_imm(src[7]);
  } else {
    if (!nm_load_at(src[1], 9, 8, offsetof(struct nm_dentry_head, d_inode)) || !inst_is_movz_imm(src[2])
        || inst_get_movz_imm_sf(src[2]) || inst_get_movz_imm_rd(src[2]) != 8 || inst_get_movz_imm_hw(src[2])
        || inst_get_movz_imm_imm16(src[2]) != 0x7ff)
      return -EOPNOTSUPP;
    for (unsigned int i = 3; i <= 10; i++)
      if (!inst_is_stp(src[i]) || bit(src[i], 26) || inst_get_stp_size(src[i]) != 2 || inst_get_stp_mode(src[i]) != 2
          || inst_get_stp_rn(src[i]) != 1 || inst_get_stp_rt(src[i]) != 31 || inst_get_stp_rt2(src[i]) != 31
          || inst_get_stp_imm(src[i]) != 120 - (i - 3) * 16)
        return -EOPNOTSUPP;
    if (!nm_store(src[11], 3, 1) || inst_get_str_imm_rt(src[11]) != 31 || inst_get_str_imm_imm(src[11])
        || !nm_store(src[12], 2, 1) || inst_get_str_imm_rt(src[12]) != 8 || inst_get_str_imm_imm(src[12])
        || !nm_load_at(src[13], 8, 9, struct_offset.inode_superblock - 8) || !nm_load(src[14], 3, 8)
        || inst_get_ldr_imm_rt(src[14]) != 8 || !inst_is_cbz(src[15]) || !inst_get_cbz_sf(src[15])
        || inst_get_cbz_rt(src[15]) != 8 || inst_get_cbz_label(src[15]) <= 52 || !nm_rule_entry_save(src[16])
        || !inst_is_sub_imm(src[17]) || !inst_get_sub_imm_sf(src[17]) || inst_get_sub_imm_rd(src[17]) != 31
        || inst_get_sub_imm_rn(src[17]) != 31 || inst_get_sub_imm_imm(src[17]) != 48 || !nm_rule_entry_save(src[18])
        || !inst_is_add_imm(src[19]) || !inst_get_add_imm_sf(src[19]) || inst_get_add_imm_rd(src[19]) != 29
        || inst_get_add_imm_rn(src[19]) != 31 || inst_get_add_imm_imm(src[19]) != 32 || !nm_cfi_gate(&src[20], 8, 9, 12)
        || !inst_is_and_imm(src[26]) || inst_get_and_imm_sf(src[26]) || inst_get_and_imm_rd(src[26]) != 2
        || inst_get_and_imm_rn(src[26]) != 2 || inst_get_and_imm_imm(src[26]) != 0xfff || !inst_is_and_imm(src[27])
        || inst_get_and_imm_sf(src[27]) || inst_get_and_imm_rd(src[27]) != 3 || inst_get_and_imm_rn(src[27]) != 3
        || inst_get_and_imm_imm(src[27]) != 0x6000 || !inst_is_blr(src[28]) || inst_get_blr_rn(src[28]) != 8)
      return -EOPNOTSUPP;
    field = inst_get_ldr_imm_imm(src[14]);
  }
  int rc = nm_check_simple_getattr(simple, fill, path);
  if (rc)
    return rc;
  if (field < sizeof(struct nm_inode_lookup_ops) || field > 0x7fff || field % 8)
    return -EINVAL;
  struct_offset.iop_getattr = field;
  struct_offset.getattr_callback_args = path ? 4 : 3;
  struct_offset.getattr_function_args = path ? 4 : 2;
  struct_offset.getattr_context_kind = 0;
  struct_offset.fillattr_abi = 2;
  return 0;
}

// 先保留既有窗口及错误语义；新形态分别止于首个实际getattr调用的11/26条。
static int nm_find_getattr_layout_previous(const uint32_t* src, const uint32_t* simple, uintptr_t fill) {
  int old = nm_find_getattr_layout_legacy(src, simple, fill);
  if (!old || old == -EINVAL)
    return old;
  int field = -1;
  bool path = true;
  if (nm_rule_entry_save(src[0]) && nm_rule_entry_save(src[1])
      && nm_load_at(src[2], 4, 0, offsetof(struct nm_path, dentry))) {
    if (!nm_load_at(src[3], 2, 4, offsetof(struct nm_dentry_head, d_inode))
        || !nm_load_at(src[4], 3, 2, struct_offset.inode_superblock - 8) || !nm_load(src[5], 3, 3)
        || inst_get_ldr_imm_rt(src[5]) != 3 || !inst_is_cbz(src[6]) || !inst_get_cbz_sf(src[6])
        || inst_get_cbz_rt(src[6]) != 3 || inst_get_cbz_label(src[6]) <= 16
        || !nm_load_at(src[7], 0, 0, offsetof(struct nm_path, mnt)) || !nm_move(src[8], 2, 1) || !nm_move(src[9], 1, 4)
        || !inst_is_blr(src[10]) || inst_get_blr_rn(src[10]) != 3)
      return -EOPNOTSUPP;
    field = inst_get_ldr_imm_imm(src[5]);
    path = false;
  } else if (!inst_is_str_imm9(src[0]) && !inst_is_paciasp(src[0])) {
    for (unsigned i = 0; i < 5; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_load_at(src[5], 8, 0, offsetof(struct nm_path, dentry)) || !nm_move32(src[6], 21, 2)
        || !nm_move(src[7], 20, 0) || !nm_move(src[8], 19, 1) || !inst_is_movz_imm(src[9])
        || inst_get_movz_imm_sf(src[9]) || inst_get_movz_imm_rd(src[9]) != 2 || inst_get_movz_imm_hw(src[9])
        || inst_get_movz_imm_imm16(src[9]) != sizeof(struct nm_kstat_blocks) || !nm_move(src[10], 0, 1)
        || !nm_move32(src[11], 1, 31) || !nm_move32(src[12], 22, 3)
        || !nm_load_at(src[13], 23, 8, offsetof(struct nm_dentry_head, d_inode)) || !inst_is_bl(src[14])
        || (uintptr_t)&src[14] + inst_get_bl_label(src[14]) != kallsyms_lookup_name_by_suffix("memset")
        || !nm_load(src[15], 2, 19) || inst_get_ldr_imm_rt(src[15]) != 8 || inst_get_ldr_imm_imm(src[15])
        || !inst_is_orr_imm(src[16]) || inst_get_orr_imm_sf(src[16]) || inst_get_orr_imm_rd(src[16]) != 8
        || inst_get_orr_imm_rn(src[16]) != 8 || inst_get_orr_imm_imm(src[16]) != 0x7ff
        || !nm_store_at(src[17], 2, 8, 19, 0) || !nm_load(src[18], 3, 23)
        || inst_get_ldr_imm_imm(src[18]) != struct_offset.inode_superblock - 8)
      return -EOPNOTSUPP;
    int cb = inst_get_ldr_imm_rt(src[18]);
    if ((cb != 8 && cb != 9) || !nm_load(src[19], 3, cb) || inst_get_ldr_imm_rt(src[19]) != cb || !inst_is_cbz(src[20])
        || !inst_get_cbz_sf(src[20]) || inst_get_cbz_rt(src[20]) != cb || inst_get_cbz_label(src[20]) <= 20
        || !inst_is_and_imm(src[21]) || inst_get_and_imm_sf(src[21]) || inst_get_and_imm_rd(src[21]) != 3
        || inst_get_and_imm_rn(src[21]) != 22 || inst_get_and_imm_imm(src[21]) != 0x6000 || !inst_is_and_imm(src[22])
        || inst_get_and_imm_sf(src[22]) || inst_get_and_imm_rd(src[22]) != 2 || inst_get_and_imm_rn(src[22]) != 21
        || inst_get_and_imm_imm(src[22]) != 0xfff || !nm_move(src[23], 0, 20) || !nm_move(src[24], 1, 19)
        || !inst_is_blr(src[25]) || inst_get_blr_rn(src[25]) != cb)
      return -EOPNOTSUPP;
    field = inst_get_ldr_imm_imm(src[19]);
  } else
    return -EOPNOTSUPP;
  int rc = nm_check_simple_getattr(simple, fill, path);
  if (rc)
    return rc;
  if (field < sizeof(struct nm_inode_lookup_ops) || field % 8 || field > 0x7fff)
    return -EINVAL;
  struct_offset.iop_getattr = field;
  struct_offset.getattr_callback_args = path ? 4 : 3;
  struct_offset.getattr_function_args = path ? 4 : 2;
  struct_offset.getattr_context_kind = 0;
  struct_offset.fillattr_abi = 2;
  return 0;
}

// 内联simple_getattr前11条确认path→inode和stat实参；generic_fillattr本身另证两参字段复制。
static int nm_check_inline_simple_getattr(const uint32_t* src, const uint32_t* fill) {
  if (!inst_is_paciasp(src[0]) || !nm_load_at(src[1], 8, 0, offsetof(struct nm_path, dentry))
      || !nm_move32(src[2], 0, 31) || !nm_load_at(src[3], 8, 8, offsetof(struct nm_dentry_head, d_inode))
      || !nm_load_at(src[4], 9, 8, struct_offset.inode_superblock) || !nm_load(src[5], 2, 9)
      || inst_get_ldr_imm_rt(src[5]) != 9 || inst_get_ldr_imm_imm(src[5]) != offsetof(struct nm_super_head, s_dev)
      || !nm_store_at(src[6], 2, 9, 1, offsetof(struct nm_kstat_prefix, dev))
      || !nm_load_at(src[7], 9, 8, struct_offset.inode_number)
      || !nm_store_at(src[8], 3, 9, 1, offsetof(struct nm_kstat_prefix, ino)) || !nm_load(src[9], 1, 8)
      || inst_get_ldr_imm_rt(src[9]) != 9 || inst_get_ldr_imm_imm(src[9])
      || !nm_store_at(src[10], 1, 9, 1, offsetof(struct nm_kstat_prefix, mode)) || nm_find_kstat_prefix(fill) != 0)
    return -EOPNOTSUPP;
  return 0;
}

// 两个CFI入口的属性处理分别整体核对；不以“任意未写x0”跳过未知指令。
static int nm_find_getattr_layout(const uint32_t* src, const uint32_t* simple, uintptr_t fill) {
  int old = nm_find_getattr_layout_previous(src, simple, fill);
  if (!old || old == -EINVAL)
    return old;
  bool pac = inst_is_paciasp(src[0]);
  int field;
  uint32_t gate[6];
  if (pac) {
    src++;
    for (unsigned i = 0; i < 4; i++)
      if (!nm_vfs_frame_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_load_at(src[4], 8, 0, offsetof(struct nm_path, dentry)) || !nm_movz_value(src[5], 0, 10, 0x7ff)
        || !nm_load_at(src[6], 9, 8, offsetof(struct nm_dentry_head, d_inode)))
      return -EOPNOTSUPP;
    for (unsigned i = 7; i <= 15; i++)
      if (!nm_pair_store_at(src[i], 31, 31, 1, 128 - (i - 7) * 16))
        return -EOPNOTSUPP;
    if (!nm_store_at(src[16], 2, 10, 1, 0) || !nm_load_at(src[17], 8, 9, struct_offset.inode_superblock)
        || !nm_load_at(src[18], 8, 8, offsetof(struct nm_super_head, s_flags)) || !inst_is_tst_imm(src[19])
        || !inst_get_tst_imm_sf(src[19]) || inst_get_tst_imm_rn(src[19]) != 8 || inst_get_tst_imm_imm(src[19]) != 0x400
        || !nm_movz_value(src[20], 0, 8, 0x7df) || !inst_is_csel(src[21]) || inst_get_csel_sf(src[21])
        || inst_get_csel_rd(src[21]) != 8 || inst_get_csel_rn(src[21]) != 10 || inst_get_csel_rm(src[21]) != 8
        || inst_get_csel_cond(src[21]) || !nm_store_at(src[22], 2, 8, 1, 0) || !nm_load(src[23], 0, 9)
        || inst_get_ldr_imm_rt(src[23]) != 8
        || inst_get_ldr_imm_imm(src[23]) != offsetof(struct nm_inode_owner_prefix, i_flags) + 1 || !inst_is_tbz(src[24])
        || inst_get_tbz_rt(src[24]) != 8 || inst_get_tbz_bit(src[24]) != 3 || inst_get_tbz_label(src[24]) != 12
        || !nm_movz_value(src[25], 0, 8, 0x1000) || !nm_store_at(src[26], 3, 8, 1, 16)
        || !nm_movz_value(src[27], 0, 8, 0x1000) || !inst_is_movk_imm(src[28]) || inst_get_movk_imm_sf(src[28])
        || inst_get_movk_imm_rd(src[28]) != 8 || inst_get_movk_imm_hw(src[28]) != 1
        || inst_get_movk_imm_imm16(src[28]) != 32 || !nm_store_at(src[29], 3, 8, 1, 24)
        || !nm_load_at(src[30], 8, 9, struct_offset.inode_superblock - 8) || !nm_load(src[31], 3, 8)
        || inst_get_ldr_imm_rt(src[31]) != 8 || !inst_is_cbz(src[32]) || !inst_get_cbz_sf(src[32])
        || inst_get_cbz_rt(src[32]) != 8 || inst_get_cbz_label(src[32]) <= 32 || !inst_is_and_imm(src[38])
        || inst_get_and_imm_sf(src[38]) || inst_get_and_imm_rd(src[38]) != 3 || inst_get_and_imm_rn(src[38]) != 3
        || inst_get_and_imm_imm(src[38]) != 0x6000 || !inst_is_blr(src[40]) || inst_get_blr_rn(src[40]) != 8)
      return -EOPNOTSUPP;
    for (unsigned i = 0; i < 5; i++) gate[i] = src[33 + i];
    gate[5] = src[39];
    if (!nm_cfi_gate_stride(gate, 8, 9, 4) || nm_check_inline_simple_getattr(simple, (const void*)fill))
      return -EOPNOTSUPP;
    field = inst_get_ldr_imm_imm(src[31]);
  } else {
    for (unsigned i = 0; i < 6; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_load_at(src[6], 8, 0, offsetof(struct nm_path, dentry)) || !nm_move32(src[7], 22, 2)
        || !nm_move(src[8], 20, 0) || !nm_move(src[9], 19, 1)
        || !nm_load_at(src[10], 23, 8, offsetof(struct nm_dentry_head, d_inode))
        || !nm_movz_value(src[11], 0, 2, sizeof(struct nm_kstat_blocks)) || !nm_move(src[12], 0, 1)
        || !nm_move32(src[13], 1, 31) || !nm_move32(src[14], 21, 3) || !inst_is_bl(src[15])
        || (uintptr_t)&src[15] + inst_get_bl_label(src[15]) != kallsyms_lookup_name_by_suffix("memset")
        || !nm_load(src[16], 2, 19) || inst_get_ldr_imm_rt(src[16]) != 8 || inst_get_ldr_imm_imm(src[16])
        || !nm_movz_value(src[17], 0, 10, 0x401) || !inst_is_orr_imm(src[18]) || inst_get_orr_imm_sf(src[18])
        || inst_get_orr_imm_rd(src[18]) != 8 || inst_get_orr_imm_rn(src[18]) != 8
        || inst_get_orr_imm_imm(src[18]) != 0x7ff || !nm_store_at(src[19], 2, 8, 19, 0)
        || !nm_load_at(src[20], 9, 23, struct_offset.inode_superblock) || !nm_load(src[21], 1, 9)
        || inst_get_ldr_imm_rt(src[21]) != 9 || inst_get_ldr_imm_imm(src[21]) != offsetof(struct nm_super_head, s_flags)
        || !inst_is_ands_reg(src[22]) || inst_get_ands_reg_sf(src[22]) || inst_get_ands_reg_rd(src[22]) != 31
        || inst_get_ands_reg_rn(src[22]) != 9 || inst_get_ands_reg_rm(src[22]) != 10 || inst_get_ands_reg_shift(src[22])
        || inst_get_ands_reg_imm6(src[22]) || !inst_is_b_cond(src[23]) || inst_get_b_cond_cond(src[23])
        || inst_get_b_cond_label(src[23]) != 12 || !inst_is_and_imm(src[24]) || inst_get_and_imm_sf(src[24])
        || inst_get_and_imm_rd(src[24]) != 8 || inst_get_and_imm_rn(src[24]) != 8
        || inst_get_and_imm_imm(src[24]) != 0xffffffdf || !nm_store_at(src[25], 2, 8, 19, 0) || !nm_load(src[26], 0, 23)
        || inst_get_ldr_imm_rt(src[26]) != 8
        || inst_get_ldr_imm_imm(src[26]) != offsetof(struct nm_inode_owner_prefix, i_flags) + 1 || !inst_is_tbz(src[27])
        || inst_get_tbz_rt(src[27]) != 8 || inst_get_tbz_bit(src[27]) != 3 || inst_get_tbz_label(src[27]) != 16
        || !nm_load_at(src[28], 8, 19, 16) || !inst_is_orr_imm(src[29]) || !inst_get_orr_imm_sf(src[29])
        || inst_get_orr_imm_rd(src[29]) != 8 || inst_get_orr_imm_rn(src[29]) != 8
        || inst_get_orr_imm_imm(src[29]) != 0x1000 || !nm_store_at(src[30], 3, 8, 19, 16)
        || !nm_load_at(src[31], 8, 23, struct_offset.inode_superblock - 8) || !nm_load(src[32], 3, 8)
        || inst_get_ldr_imm_rt(src[32]) != 8 || !inst_is_cbz(src[33]) || !inst_get_cbz_sf(src[33])
        || inst_get_cbz_rt(src[33]) != 8 || inst_get_cbz_label(src[33]) <= 52 || !inst_is_and_imm(src[38])
        || inst_get_and_imm_sf(src[38]) || inst_get_and_imm_rd(src[38]) != 22 || inst_get_and_imm_rn(src[38]) != 22
        || inst_get_and_imm_imm(src[38]) != 0xfff || !inst_is_and_imm(src[40]) || inst_get_and_imm_sf(src[40])
        || inst_get_and_imm_rd(src[40]) != 21 || inst_get_and_imm_rn(src[40]) != 21
        || inst_get_and_imm_imm(src[40]) != 0x6000 || !nm_move(src[42], 0, 20) || !nm_move(src[43], 1, 19)
        || !nm_move32(src[44], 2, 22) || !nm_move32(src[45], 3, 21) || !inst_is_blr(src[46])
        || inst_get_blr_rn(src[46]) != 8)
      return -EOPNOTSUPP;
    for (unsigned i = 0; i < 4; i++) gate[i] = src[34 + i];
    gate[4] = src[39];
    gate[5] = src[41];
    if (!nm_cfi_gate_stride(gate, 8, 9, 20) || nm_check_simple_getattr(simple, fill, true))
      return -EOPNOTSUPP;
    field = inst_get_ldr_imm_imm(src[32]);
  }
  if (field < sizeof(struct nm_inode_lookup_ops) || field % 8 || field > 0x7fff)
    return -EINVAL;
  struct_offset.iop_getattr = field;
  struct_offset.getattr_callback_args = 4;
  struct_offset.getattr_function_args = 4;
  struct_offset.getattr_context_kind = 0;
  struct_offset.fillattr_abi = 2;
  return 0;
}

static int calculate_function_inode_callbacks(void) {
  const uint32_t* drop = (const void*)kallsyms_lookup_name_by_suffix("ext4_drop_inode");
  const uint32_t* attr = (const void*)kallsyms_lookup_name_by_suffix("vfs_getattr_nosec");
  const uint32_t* simple = (const void*)kallsyms_lookup_name_by_suffix("simple_getattr");
  uintptr_t fill = kallsyms_lookup_name_by_suffix("generic_fillattr");
  if (!drop || !attr || !simple || !fill)
    return -ENOENT;
  int hash = nm_find_inode_hash(drop);
  if (hash < 0)
    return hash;
  int rc = nm_find_getattr_layout(attr, simple, fill);
  if (rc)
    return rc;
  struct_offset.inode_hash = hash;
  nm_log_info("layout: inode hash=%d getattr=%d callback/function=%d/%d context=%d\n", hash, struct_offset.iop_getattr,
              struct_offset.getattr_callback_args, struct_offset.getattr_function_args,
              struct_offset.getattr_context_kind);
  return 0;
}
