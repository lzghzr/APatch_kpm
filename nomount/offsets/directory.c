/* SPDX-License-Identifier: GPL-2.0-or-later */
static int nm_check_directory_iteration_legacy(const uint32_t* src, int slot) {
  for (unsigned int i = 0; i < 5; i++)
    if (!nm_rule_entry_save(src[i]))
      return -EOPNOTSUPP;
  bool shared = nm_rule_entry_save(src[5]);
  if (shared) {
    if (slot != offsetof(struct nm_file_iteration_ops, iterate_shared) || !inst_is_ldp(src[6]) || bit(src[6], 26)
        || inst_get_ldp_size(src[6]) != 2 || inst_get_ldp_mode(src[6]) != 2 || inst_get_ldp_rn(src[6]) != 0
        || inst_get_ldp_rt(src[6]) != 22 || inst_get_ldp_rt2(src[6]) != 8
        || inst_get_ldp_imm(src[6]) != struct_offset.file_inode_ops || !nm_move(src[7], 19, 0)
        || !nm_move(src[8], 20, 1) || !nm_load_at(src[9], 23, 8, slot) || !inst_is_cbz(src[10])
        || !inst_get_cbz_sf(src[10]) || inst_get_cbz_rt(src[10]) != 23 || inst_get_cbz_label(src[10]) <= 4
        || !nm_move(src[11], 0, 19))
      return -EOPNOTSUPP;
  } else {
    if (slot != offsetof(struct nm_file_iteration_ops, iterate) || !nm_move(src[5], 19, 0) || !inst_is_movn_imm(src[6])
        || inst_get_movn_imm_sf(src[6]) || inst_get_movn_imm_rd(src[6]) != 20 || inst_get_movn_imm_hw(src[6])
        || inst_get_movn_imm_imm16(src[6]) != 19
        || !nm_load_at(src[7], 2, 0, struct_offset.file_inode_ops + offsetof(struct nm_file_inode_ops, f_op))
        || !nm_load_at(src[8], 22, 0, struct_offset.file_inode_ops) || !nm_load_at(src[9], 2, 2, slot)
        || !inst_is_cbz(src[10]) || !inst_get_cbz_sf(src[10]) || inst_get_cbz_rt(src[10]) != 2
        || inst_get_cbz_label(src[10]) <= 4 || !nm_move(src[11], 21, 1))
      return -EOPNOTSUPP;
  }
  struct_offset.fop_iterate = offsetof(struct nm_file_iteration_ops, iterate);
  struct_offset.fop_iterate_shared = shared ? slot : -1;
  return 0;
}

// 只核对读取iterate槽之前的参数保存与f_inode/f_op共同片段；后续执行仍交原生iterate_dir。
static int nm_check_directory_iteration(const uint32_t* src, int slot) {
  int rc = nm_check_directory_iteration_legacy(src, slot);
  if (!rc || rc == -EINVAL)
    return rc;
  if (inst_is_paciasp(src[0]))
    src++;
  bool scs = inst_is_str_imm9(src[0]);
  unsigned int pair = scs ? 7 : 6;
  for (unsigned i = 0; i < pair; i++)
    if (!nm_rule_entry_save(src[i]))
      return -EOPNOTSUPP;
  bool gcc = nm_move(src[6], 22, 1) && nm_move(src[7], 19, 0);
  if (gcc) {
    if (!nm_load_at(src[8], 1, 0, struct_offset.file_inode_ops + offsetof(struct nm_file_inode_ops, f_op))
        || !nm_load_at(src[9], 21, 0, struct_offset.file_inode_ops) || !nm_load_at(src[10], 2, 1, slot)
        || !inst_is_cbz(src[11]) || !inst_get_cbz_sf(src[11]) || inst_get_cbz_rt(src[11]) != 2
        || inst_get_cbz_label(src[11]) <= 4)
      return -EOPNOTSUPP;
  } else {
    uint32_t load = src[pair];
    int callback = inst_get_ldr_imm_rt(src[pair + 3]);
    if (!inst_is_ldp(load) || bit(load, 26) || inst_get_ldp_size(load) != 2 || inst_get_ldp_mode(load) != 2
        || inst_get_ldp_rt(load) != 23 || inst_get_ldp_rt2(load) != 8 || inst_get_ldp_rn(load) != 0
        || inst_get_ldp_imm(load) != struct_offset.file_inode_ops || !nm_move(src[pair + 1], 19, 0)
        || !(nm_move(src[pair + 2], 22, 1) || nm_move(src[pair + 2], 21, 1) || nm_move(src[pair + 2], 20, 1))
        || (callback != 9 && callback != 22) || !nm_load_at(src[pair + 3], callback, 8, slot)
        || !inst_is_cbz(src[pair + 4]) || !inst_get_cbz_sf(src[pair + 4]) || inst_get_cbz_rt(src[pair + 4]) != callback
        || inst_get_cbz_label(src[pair + 4]) <= 4)
      return -EOPNOTSUPP;
  }
  if (slot != offsetof(struct nm_file_iteration_ops, iterate_shared)
      && slot != offsetof(struct nm_file_iopoll_iteration_ops, iterate_shared))
    return -EINVAL;
  struct_offset.fop_iterate = slot - sizeof(void*);
  struct_offset.fop_iterate_shared = slot;
  return 0;
}

// __dentry_kill前23／17条核对prune槽与实际调用，原生调用须保留x19。
static int nm_find_dentry_lifecycle_legacy(const uint32_t* src, uintptr_t dead, uintptr_t start, uintptr_t end) {
  for (unsigned int i = 0; i < 4; i++)
    if (!nm_rule_entry_save(src[i]))
      return -EOPNOTSUPP;
  bool saved = nm_rule_entry_save(src[4]);
  if (saved) {
    if (!nm_load_at(src[5], 8, 0, offsetof(struct nm_dentry_head, d_parent)) || !nm_move(src[6], 19, 0)
        || !nm_compare(src[7], 0, 8) || !nm_add_at(src[8], 0, 0, struct_offset.dentry_lock) || !inst_is_csel(src[9])
        || !inst_get_csel_sf(src[9]) || inst_get_csel_rd(src[9]) != 21 || inst_get_csel_rn(src[9]) != 31
        || inst_get_csel_rm(src[9]) != 8 || inst_get_csel_cond(src[9]) != 0)
      return -EOPNOTSUPP;
  } else {
    if (!nm_add_at(src[4], 21, 0, struct_offset.dentry_lock) || !nm_move(src[5], 19, 0)
        || !nm_load_at(src[6], 20, 0, offsetof(struct nm_dentry_head, d_parent)) || !nm_compare(src[7], 0, 20)
        || !nm_move(src[8], 0, 21) || !inst_is_csel(src[9]) || !inst_get_csel_sf(src[9])
        || inst_get_csel_rd(src[9]) != 20 || inst_get_csel_rn(src[9]) != 20 || inst_get_csel_rm(src[9]) != 31
        || inst_get_csel_cond(src[9]) != 1)
      return -EOPNOTSUPP;
  }
  int flag = saved ? 8 : 0, ops = saved ? 8 : 0, callback = saved ? 20 : 1;
  if (!inst_is_bl(src[10]) || !nm_code_matches((uintptr_t)&src[10] + inst_get_bl_label(src[10]), dead, start, end)
      || !nm_load(src[11], 2, 19) || inst_get_ldr_imm_rt(src[11]) != flag || inst_get_ldr_imm_imm(src[11])
      || !inst_is_tbz(src[12]) || inst_get_tbz_rt(src[12]) != flag || inst_get_tbz_bit(src[12]) != 4
      || inst_get_tbz_label(src[12]) <= (saved ? 40 : 16) || !nm_load_at(src[13], ops, 19, struct_offset.dentry_ops)
      || !nm_load(src[14], 3, ops) || inst_get_ldr_imm_rt(src[14]) != callback)
    return -EOPNOTSUPP;
  if (saved) {
    if (!nm_cfi_gate(&src[15], 20, 8, 8) || !nm_move(src[21], 0, 19) || !inst_is_blr(src[22])
        || inst_get_blr_rn(src[22]) != 20)
      return -EOPNOTSUPP;
  } else if (!nm_move(src[15], 0, 19) || !inst_is_blr(src[16]) || inst_get_blr_rn(src[16]) != 1) {
    return -EOPNOTSUPP;
  }
  int release = inst_get_ldr_imm_imm(src[14]) - (int)offsetof(struct nm_dentry_release_prune, d_prune);
  if (release != sizeof(struct nm_dentry_control_ops) && release != sizeof(struct nm_dentry_control_ops) + 8)
    return -EOPNOTSUPP;
  struct_offset.dop_release = release;
  struct_offset.dop_init = release == sizeof(struct nm_dentry_control_ops) ? -1 : sizeof(struct nm_dentry_control_ops);
  return 0;
}

// empty_dir_readdir仅枚举点项；止于首个actor返回检查，分别30／20条。
static int nm_find_directory_actor_legacy(const uint32_t* src) {
  if (struct_offset.file_inode_ops < (int)sizeof(struct nm_path))
    return -EINVAL;
  int dentry = struct_offset.file_inode_ops - (int)offsetof(struct nm_file_path_inode_ops, f_inode)
               + (int)offsetof(struct nm_file_path_inode_ops, f_path.dentry);
  bool saved = nm_rule_entry_save(src[4]);
  for (unsigned int i = 0; i < 4; i++)
    if (!nm_rule_entry_save(src[i]))
      return -EOPNOTSUPP;
  int call;
  if (saved) {
    if (!nm_rule_entry_save(src[5]) || !nm_load_at(src[6], 8, 1, offsetof(struct nm_dir_context, pos))
        || !nm_move(src[7], 19, 1) || !inst_is_subs_imm(src[8]) || !inst_get_subs_imm_sf(src[8])
        || inst_get_subs_imm_rd(src[8]) != 31 || inst_get_subs_imm_rn(src[8]) != 8 || inst_get_subs_imm_imm(src[8]) != 1
        || !inst_is_b_cond(src[9]) || inst_get_b_cond_cond(src[9]) != 0 || inst_get_b_cond_label(src[9]) <= 80
        || !inst_is_cbnz(src[10]) || !inst_get_cbnz_sf(src[10]) || inst_get_cbnz_rt(src[10]) != 8
        || inst_get_cbnz_label(src[10]) <= 76 || !nm_load_at(src[11], 20, 19, offsetof(struct nm_dir_context, actor))
        || !nm_cfi_gate(&src[12], 20, 8, 44) || !nm_zero64(src[18], 3) || !nm_load_at(src[19], 8, 0, dentry)
        || !inst_is_adrp(src[20]) || inst_get_adrp_rd(src[20]) != 1 || !inst_is_add_imm(src[21])
        || !inst_get_add_imm_sf(src[21]) || inst_get_add_imm_rd(src[21]) != 1 || inst_get_add_imm_rn(src[21]) != 1
        || !nm_move(src[22], 21, 0) || !nm_move(src[23], 0, 19) || !inst_is_movz_imm(src[24])
        || inst_get_movz_imm_sf(src[24]) || inst_get_movz_imm_rd(src[24]) != 2 || inst_get_movz_imm_hw(src[24])
        || inst_get_movz_imm_imm16(src[24]) != 1 || !nm_load_at(src[25], 8, 8, offsetof(struct nm_dentry_head, d_inode))
        || !inst_is_movz_imm(src[26]) || inst_get_movz_imm_sf(src[26]) || inst_get_movz_imm_rd(src[26]) != 5
        || inst_get_movz_imm_hw(src[26]) || inst_get_movz_imm_imm16(src[26]) != 4
        || !nm_load_at(src[27], 4, 8, struct_offset.inode_number) || !inst_is_blr(src[28])
        || inst_get_blr_rn(src[28]) != 20)
      return -EOPNOTSUPP;
    call = 28;
  } else {
    if (!nm_move(src[4], 20, 0) || !nm_move(src[5], 19, 1)
        || !nm_load_at(src[6], 0, 1, offsetof(struct nm_dir_context, pos)) || !inst_is_cbnz(src[7])
        || !inst_get_cbnz_sf(src[7]) || inst_get_cbnz_rt(src[7]) != 0 || inst_get_cbnz_label(src[7]) <= 48
        || !nm_load_at(src[8], 0, 20, dentry) || !inst_is_movz_imm(src[9]) || inst_get_movz_imm_sf(src[9])
        || inst_get_movz_imm_rd(src[9]) != 2 || inst_get_movz_imm_hw(src[9]) || inst_get_movz_imm_imm16(src[9]) != 1
        || !nm_load_at(src[10], 6, 1, offsetof(struct nm_dir_context, actor)) || !nm_zero64(src[11], 3)
        || !inst_is_movz_imm(src[12]) || inst_get_movz_imm_sf(src[12]) || inst_get_movz_imm_rd(src[12]) != 5
        || inst_get_movz_imm_hw(src[12]) || inst_get_movz_imm_imm16(src[12]) != 4
        || !nm_load_at(src[13], 4, 0, offsetof(struct nm_dentry_head, d_inode)) || !nm_move(src[14], 0, 1)
        || !inst_is_adrp(src[15]) || inst_get_adrp_rd(src[15]) != 1 || !inst_is_add_imm(src[16])
        || !inst_get_add_imm_sf(src[16]) || inst_get_add_imm_rd(src[16]) != 1 || inst_get_add_imm_rn(src[16]) != 1
        || !nm_load_at(src[17], 4, 4, struct_offset.inode_number) || !inst_is_blr(src[18])
        || inst_get_blr_rn(src[18]) != 6)
      return -EOPNOTSUPP;
    call = 18;
  }
  uint32_t result = src[call + 1];
  if (!inst_is_cbnz(result) || inst_get_cbnz_sf(result) || inst_get_cbnz_rt(result) != 0
      || inst_get_cbnz_label(result) <= 0)
    return -EOPNOTSUPP;
  return 0;
}

// prune以DCACHE_OP_PRUNE位4和实际dentry实参锚定，release/init来自已核对的连续片段。
static int nm_dentry_prune_slot(int slot) {
  int release = slot - (int)offsetof(struct nm_dentry_release_prune, d_prune);
  if (release != sizeof(struct nm_dentry_control_ops) && release != sizeof(struct nm_dentry_control_ops) + 8)
    return -EOPNOTSUPP;
  struct_offset.dop_release = release;
  struct_offset.dop_init = release == sizeof(struct nm_dentry_control_ops) ? -1 : sizeof(struct nm_dentry_control_ops);
  return 0;
}

static int nm_find_dentry_lifecycle(const uint32_t* src, uintptr_t dead, uintptr_t start, uintptr_t end) {
  int old = nm_find_dentry_lifecycle_legacy(src, dead, start, end);
  if (!old || old == -EINVAL)
    return old;
  bool pac = inst_is_paciasp(src[0]);
  if (pac)
    src++;
  // GCC把prune块放在前向TBNZ目标处；只读入口13条和目标6条，不扫描中间函数体。
  if (nm_move(src[3], 19, 0)) {
    for (unsigned i = 0; i < 3; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_store_at(src[4], 3, 21, 31, 32) || !nm_add_at(src[5], 21, 0, struct_offset.dentry_lock)
        || !nm_move(src[6], 0, 21) || !nm_load_at(src[7], 20, 19, offsetof(struct nm_dentry_head, d_parent))
        || !nm_compare(src[8], 20, 19) || !inst_is_csel(src[9]) || !inst_get_csel_sf(src[9])
        || inst_get_csel_rd(src[9]) != 20 || inst_get_csel_rn(src[9]) != 20 || inst_get_csel_rm(src[9]) != 31
        || inst_get_csel_cond(src[9]) != 1 || !inst_is_bl(src[10])
        || !nm_code_matches((uintptr_t)&src[10] + inst_get_bl_label(src[10]), dead, start, end)
        || !nm_load(src[11], 2, 19) || inst_get_ldr_imm_rt(src[11]) || inst_get_ldr_imm_imm(src[11])
        || !inst_is_tbnz(src[12]) || inst_get_tbnz_rt(src[12]) || inst_get_tbnz_bit(src[12]) != 4)
      return -EOPNOTSUPP;
    long delta = inst_get_tbnz_label(src[12]);
    uintptr_t target = (uintptr_t)&src[12] + delta;
    if (delta < 4 || delta > 384 || target < start || target > end || end - target < 24)
      return -EOPNOTSUPP;
    const uint32_t* block = (const void*)target;
    if (!nm_load_at(block[0], 1, 19, struct_offset.dentry_ops) || !nm_move(block[1], 0, 19) || !nm_load(block[2], 3, 1)
        || inst_get_ldr_imm_rt(block[2]) != 1 || !inst_is_blr(block[3]) || inst_get_blr_rn(block[3]) != 1
        || !nm_load(block[4], 2, 19) || inst_get_ldr_imm_rt(block[4]) || inst_get_ldr_imm_imm(block[4])
        || !inst_is_b(block[5]) || (uintptr_t)&block[5] + inst_get_b_label(block[5]) != (uintptr_t)&src[13])
      return -EOPNOTSUPP;
    return nm_dentry_prune_slot(inst_get_ldr_imm_imm(block[2]));
  }
  bool scs = inst_is_str_imm9(src[0]);
  unsigned p = scs ? 5 : 4;
  for (unsigned i = 0; i < p; i++)
    if (!nm_rule_entry_save(src[i]))
      return -EOPNOTSUPP;
  if (!nm_load_at(src[p], 8, 0, offsetof(struct nm_dentry_head, d_parent))
      || !nm_add_at(src[p + 1], 20, 0, struct_offset.dentry_lock))
    return -EOPNOTSUPP;
  unsigned flag;
  if (pac) {
    if (!inst_is_ldar(src[p + 2]) || inst_get_ldar_size(src[p + 2]) != 2 || inst_get_ldar_rn(src[p + 2]) != 20
        || inst_get_ldar_rt(src[p + 2]) != 9 || !nm_compare(src[p + 3], 8, 0) || !inst_is_csel(src[p + 4])
        || !inst_get_csel_sf(src[p + 4]) || inst_get_csel_rd(src[p + 4]) != 22 || inst_get_csel_rn(src[p + 4]) != 31
        || inst_get_csel_rm(src[p + 4]) != 8 || inst_get_csel_cond(src[p + 4]) || !inst_is_cbz(src[p + 5])
        || inst_get_cbz_sf(src[p + 5]) || inst_get_cbz_rt(src[p + 5]) != 9 || inst_get_cbz_label(src[p + 5]) <= 64
        || !nm_load(src[p + 6], 2, 0) || inst_get_ldr_imm_rt(src[p + 6]) != 8 || inst_get_ldr_imm_imm(src[p + 6])
        || !nm_move(src[p + 7], 19, 0) || !inst_is_movn_imm(src[p + 8]) || inst_get_movn_imm_sf(src[p + 8])
        || inst_get_movn_imm_rd(src[p + 8]) != 9 || inst_get_movn_imm_hw(src[p + 8])
        || inst_get_movn_imm_imm16(src[p + 8]) != 127
        || !nm_store_at(src[p + 9], 2, 9, 0, struct_offset.dentry_lock + 4))
      return -EOPNOTSUPP;
    flag = p + 10;
  } else {
    if (!nm_move(src[p + 2], 19, 0) || !nm_compare(src[p + 3], 8, 0) || !nm_move(src[p + 4], 0, 20)
        || !inst_is_csel(src[p + 5]) || !inst_get_csel_sf(src[p + 5]) || inst_get_csel_rn(src[p + 5]) != 31
        || inst_get_csel_rm(src[p + 5]) != 8 || inst_get_csel_cond(src[p + 5]))
      return -EOPNOTSUPP;
    // 非 SCS 形态也可用已保存的 x21 接收 parent；x19 保留 dentry，x0 传 lockref。
    int parent = inst_get_csel_rd(src[p + 5]);
    if ((parent != 22 && (scs || parent != 21 || !nm_store_at(src[1], 3, 21, 31, 16))) || !inst_is_bl(src[p + 6])
        || !nm_code_matches((uintptr_t)&src[p + 6] + inst_get_bl_label(src[p + 6]), dead, start, end)
        || !nm_load(src[p + 7], 2, 19) || inst_get_ldr_imm_rt(src[p + 7]) != 8 || inst_get_ldr_imm_imm(src[p + 7]))
      return -EOPNOTSUPP;
    flag = p + 8;
  }
  if (!inst_is_tbz(src[flag]) || inst_get_tbz_rt(src[flag]) != 8 || inst_get_tbz_bit(src[flag]) != 4
      || !nm_load_at(src[flag + 1], 8, 19, struct_offset.dentry_ops))
    return -EOPNOTSUPP;
  unsigned load = flag + 2, call;
  int cb = scs ? 21 : 8;
  if (scs) {
    if (!nm_load(src[load], 3, 8) || inst_get_ldr_imm_rt(src[load]) != cb
        || !nm_cfi_gate_stride(&src[load + 1], cb, 8, 8) || !nm_move(src[load + 7], 0, 19))
      return -EOPNOTSUPP;
    call = load + 8;
  } else {
    if (!nm_move(src[load], 0, 19) || !nm_load(src[++load], 3, 8) || inst_get_ldr_imm_rt(src[load]) != cb)
      return -EOPNOTSUPP;
    call = load + 1;
  }
  if (inst_get_tbz_label(src[flag]) <= (int)(call - flag) * 4 || !inst_is_blr(src[call])
      || inst_get_blr_rn(src[call]) != cb)
    return -EOPNOTSUPP;
  return nm_dentry_prune_slot(inst_get_ldr_imm_imm(src[load]));
}

static int nm_find_directory_actor(const uint32_t* src) {
  int old = nm_find_directory_actor_legacy(src);
  if (!old || old == -EINVAL)
    return old;
  if (inst_is_paciasp(src[0]))
    src++;
  int dentry = struct_offset.file_inode_ops - (int)offsetof(struct nm_file_path_inode_ops, f_inode)
               + (int)offsetof(struct nm_file_path_inode_ops, f_path.dentry);
  bool gcc = nm_move(src[4], 20, 0);
  unsigned p = inst_is_str_imm9(src[0]) ? 6 : 4, a, call;
  for (unsigned i = 0; i < p; i++)
    if (!nm_rule_entry_save(src[i]))
      return -EOPNOTSUPP;
  if (gcc) {
    if (!nm_move(src[5], 19, 1) || !nm_load_at(src[6], 0, 1, offsetof(struct nm_dir_context, pos))
        || !inst_is_cbz(src[7]) || !inst_get_cbz_sf(src[7]) || inst_get_cbz_rt(src[7])
        || inst_get_cbz_label(src[7]) != 32)
      return -EOPNOTSUPP;
    a = 15;
    if (!nm_load_at(src[a], 3, 20, dentry) || !nm_move(src[a + 1], 0, 1)
        || !nm_load_at(src[a + 2], 6, 1, offsetof(struct nm_dir_context, actor)) || !inst_is_adrp(src[a + 3])
        || inst_get_adrp_rd(src[a + 3]) != 1 || !inst_is_add_imm(src[a + 4]) || !inst_get_add_imm_sf(src[a + 4])
        || inst_get_add_imm_rd(src[a + 4]) != 1 || inst_get_add_imm_rn(src[a + 4]) != 1
        || !nm_movz_value(src[a + 5], 0, 2, 1)
        || !nm_load_at(src[a + 6], 4, 3, offsetof(struct nm_dentry_head, d_inode))
        || !nm_movz_value(src[a + 7], 0, 5, 4) || !nm_zero64(src[a + 8], 3)
        || !nm_load_at(src[a + 9], 4, 4, struct_offset.inode_number) || !inst_is_blr(src[a + 10])
        || inst_get_blr_rn(src[a + 10]) != 6)
      return -EOPNOTSUPP;
    call = a + 10;
  } else {
    int file = p == 4 ? 20 : inst_get_mov_reg_rd(src[p + 2]);
    if (!nm_load_at(src[p], 8, 1, offsetof(struct nm_dir_context, pos)) || !nm_move(src[p + 1], 19, 1)
        || (file != 20 && file != 22) || !nm_move(src[p + 2], file, 0) || !inst_is_subs_imm(src[p + 3])
        || !inst_get_subs_imm_sf(src[p + 3]) || inst_get_subs_imm_rd(src[p + 3]) != 31
        || inst_get_subs_imm_rn(src[p + 3]) != 8 || inst_get_subs_imm_imm(src[p + 3]) != 1
        || !inst_is_b_cond(src[p + 4]) || inst_get_b_cond_cond(src[p + 4]) || inst_get_b_cond_label(src[p + 4]) <= 48
        || !inst_is_cbnz(src[p + 5]) || !inst_get_cbnz_sf(src[p + 5]) || inst_get_cbnz_rt(src[p + 5]) != 8
        || inst_get_cbnz_label(src[p + 5]) <= 48)
      return -EOPNOTSUPP;
    a = p + 6;
    if (p == 4) {
      if (!nm_load_at(src[a], 8, file, dentry) || !inst_is_adrp(src[a + 1]) || inst_get_adrp_rd(src[a + 1]) != 1
          || !nm_load_at(src[a + 2], 9, 19, offsetof(struct nm_dir_context, actor)) || !inst_is_add_imm(src[a + 3])
          || !inst_get_add_imm_sf(src[a + 3]) || inst_get_add_imm_rd(src[a + 3]) != 1
          || inst_get_add_imm_rn(src[a + 3]) != 1 || !nm_move(src[a + 4], 0, 19) || !nm_movz_value(src[a + 5], 0, 2, 1)
          || !nm_zero64(src[a + 6], 3) || !nm_movz_value(src[a + 7], 0, 5, 4)
          || !nm_load_at(src[a + 8], 8, 8, offsetof(struct nm_dentry_head, d_inode))
          || !nm_load_at(src[a + 9], 4, 8, struct_offset.inode_number) || !inst_is_blr(src[a + 10])
          || inst_get_blr_rn(src[a + 10]) != 9)
        return -EOPNOTSUPP;
      call = a + 10;
    } else {
      int cb = file == 20 ? 21 : 20;
      if (!nm_load_at(src[a], cb, 19, offsetof(struct nm_dir_context, actor))
          || !nm_cfi_gate_stride(&src[a + 1], cb, 8, 44) || !nm_zero64(src[a + 7], 3)
          || !nm_load_at(src[a + 8], 8, file, dentry) || !inst_is_adrp(src[a + 9]) || inst_get_adrp_rd(src[a + 9]) != 1
          || !inst_is_add_imm(src[a + 10]) || !inst_get_add_imm_sf(src[a + 10]) || inst_get_add_imm_rd(src[a + 10]) != 1
          || inst_get_add_imm_rn(src[a + 10]) != 1 || !nm_movz_value(src[a + 11], 0, 2, 1)
          || !nm_load_at(src[a + 12], 8, 8, offsetof(struct nm_dentry_head, d_inode))
          || !nm_movz_value(src[a + 13], 0, 5, 4) || !nm_move(src[a + 14], 0, 19)
          || !nm_load_at(src[a + 15], 4, 8, struct_offset.inode_number) || !inst_is_blr(src[a + 16])
          || inst_get_blr_rn(src[a + 16]) != cb)
        return -EOPNOTSUPP;
      call = a + 16;
    }
    if (inst_get_b_cond_label(src[p + 4]) <= (int)(call - p - 4) * 4
        || inst_get_cbnz_label(src[p + 5]) <= (int)(call - p - 5) * 4)
      return -EOPNOTSUPP;
  }
  if (!inst_is_cbnz(src[call + 1]) || inst_get_cbnz_sf(src[call + 1]) || inst_get_cbnz_rt(src[call + 1]) != 0)
    return -EOPNOTSUPP;
  return 0;
}

static int calculate_function_directory_callbacks(void) {
  const uint32_t* kill = (const void*)kallsyms_lookup_name_by_suffix("__dentry_kill");
  const uint32_t* actor = (const void*)kallsyms_lookup_name_by_suffix("empty_dir_readdir");
  uintptr_t dead = kallsyms_lookup_name_by_suffix("lockref_mark_dead");
  if (!kill || !actor || !dead)
    return -ENOENT;
  int rc = nm_find_dentry_lifecycle(kill, dead, kallsyms_lookup_name("_stext"), kallsyms_lookup_name("_etext"));
  if (rc)
    return rc;
  rc = nm_find_directory_actor(actor);
  if (rc)
    return rc;
  struct_offset.dir_actor_abi = 0;
  nm_log_info("layout: directory init/release=%d/%d actor=%d\n", struct_offset.dop_init, struct_offset.dop_release,
              struct_offset.dir_actor_abi);
  return 0;
}
