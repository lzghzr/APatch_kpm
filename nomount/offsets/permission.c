/* SPDX-License-Identifier: GPL-2.0-or-later */
// inode_permission包装层首7条核对NULL mount及inode/mask传递；原生入口读取x1和w2。
static int calculate_function_permission_abi_legacy(void) {
  const uint32_t* src = (const void*)kallsyms_lookup_name_by_suffix("inode_permission");
  const uint32_t* native = (const void*)kallsyms_lookup_name_by_suffix("inode_permission2");
  if (!src || !native)
    return -ENOENT;
  bool saved = nm_rule_entry_save(src[1]);
  if (!nm_rule_entry_save(src[0]))
    return -EOPNOTSUPP;
  if (saved) {
    if (!nm_rule_entry_save(src[2]) || !nm_move32(src[3], 2, 1) || !nm_move(src[4], 1, 0) || !nm_zero64(src[5], 0))
      return -EOPNOTSUPP;
    for (unsigned int i = 0; i < 5; i++)
      if (!nm_rule_entry_save(native[i]))
        return -EOPNOTSUPP;
    if (!nm_move32(native[5], 19, 2) || !nm_move(native[6], 20, 1) || !inst_is_tbnz(native[7])
        || inst_get_tbnz_rt(native[7]) != 2 || inst_get_tbnz_bit(native[7]) != 1 || inst_get_tbnz_label(native[7]) <= 0)
      return -EOPNOTSUPP;
  } else {
    if (!nm_move(src[1], 3, 0) || !nm_move32(src[2], 2, 1) || !nm_rule_entry_save(src[3]) || !nm_move(src[4], 1, 3)
        || !nm_zero64(src[5], 0) || !nm_rule_entry_save(native[0]) || !nm_rule_entry_save(native[1])
        || !nm_load_at(native[2], 3, 1, struct_offset.inode_superblock) || !inst_is_tbz(native[3])
        || inst_get_tbz_rt(native[3]) != 2 || inst_get_tbz_bit(native[3]) != 1 || inst_get_tbz_label(native[3]) <= 0)
      return -EOPNOTSUPP;
  }
  if (!inst_is_bl(src[6])
      || !nm_code_matches((uintptr_t)&src[6] + inst_get_bl_label(src[6]), (uintptr_t)native,
                          kallsyms_lookup_name("_stext"), kallsyms_lookup_name("_etext")))
    return -EOPNOTSUPP;
  struct_offset.permission_abi = 0;
  nm_log_info("layout: permission ABI=%d\n", struct_offset.permission_abi);
  return 0;
}

// 区分原生两参入口与NULL mount的三参包装；按实参来源匹配，不按内核版本选ABI。
static int calculate_function_permission_abi(void) {
  int old = calculate_function_permission_abi_legacy();
  if (!old || old == -EINVAL)
    return old;
  const uint32_t* src = (const void*)kallsyms_lookup_name_by_suffix("inode_permission");
  const uint32_t* native = (const void*)kallsyms_lookup_name_by_suffix("inode_permission2");
  if (!src)
    return -ENOENT;
  if (!native) {
    unsigned int i = 0;
    while (i < 8 && nm_vfs_frame_save(src[i])) i++;
    if (i == 8 || !nm_move32(src[i], 19, 1) || !nm_move(src[i + 1], 20, 0) || !inst_is_tbnz(src[i + 2])
        || inst_get_tbnz_rt(src[i + 2]) != 1 || inst_get_tbnz_bit(src[i + 2]) != 1
        || inst_get_tbnz_label(src[i + 2]) <= 4 || !nm_load(src[i + 3], 0, 20) || inst_get_ldr_imm_rt(src[i + 3]) != 8
        || inst_get_ldr_imm_imm(src[i + 3]) != offsetof(struct nm_inode_owner_prefix, i_opflags)
        || !inst_is_tbz(src[i + 4]) || inst_get_tbz_rt(src[i + 4]) != 8 || inst_get_tbz_bit(src[i + 4])
        || inst_get_tbz_label(src[i + 4]) <= 4 || !nm_move(src[i + 5], 0, 20) || !nm_move32(src[i + 6], 1, 19)
        || !inst_is_bl(src[i + 7]))
      return old;
    uintptr_t target = kallsyms_lookup_name_by_suffix("generic_permission");
    if (!target || (uintptr_t)&src[i + 7] + inst_get_bl_label(src[i + 7]) != target)
      return -EOPNOTSUPP;
    struct_offset.permission_abi = 1;
    return 0;
  }
  unsigned int call;
  uintptr_t call_target = (uintptr_t)native;
  if (nm_rule_entry_save(src[0]) && nm_rule_entry_save(src[1]) && nm_move32(src[2], 2, 1) && nm_move(src[3], 1, 0)
      && nm_zero64(src[4], 0) && inst_is_bl(src[5])) {
    call = 5;
    // 新三参入口：最短两条序言后检查mask，或先保存mount/inode/mask后检查。
    if (!nm_rule_entry_save(native[0]) || !nm_rule_entry_save(native[1]))
      return -EOPNOTSUPP;
    bool compact = inst_is_tbnz(native[2]) && inst_get_tbnz_rt(native[2]) == 2 && inst_get_tbnz_bit(native[2]) == 1
                   && inst_get_tbnz_label(native[2]) > 4;
    bool saved = nm_rule_entry_save(native[2]) && nm_rule_entry_save(native[3]) && nm_move32(native[4], 19, 2)
                 && nm_move(native[5], 20, 1) && nm_move(native[6], 8, 0) && inst_is_tbnz(native[7])
                 && inst_get_tbnz_rt(native[7]) == 2 && inst_get_tbnz_bit(native[7]) == 1
                 && inst_get_tbnz_label(native[7]) > 4;
    if (!compact && !saved)
      return -EOPNOTSUPP;
  } else if (nm_rule_entry_save(src[0]) && nm_move32(src[1], 2, 1) && nm_move(src[2], 3, 0)
             && nm_rule_entry_save(src[3]) && nm_load_at(src[4], 0, 0, struct_offset.inode_superblock)
             && inst_is_tbnz(src[5]) && inst_get_tbnz_rt(src[5]) == 2 && inst_get_tbnz_bit(src[5]) == 1
             && inst_get_tbnz_label(src[5]) > 4 && nm_zero64(src[6], 0) && nm_move(src[7], 1, 3) && inst_is_bl(src[8])
             && nm_rule_entry_save(native[0]) && nm_rule_entry_save(native[1])
             && nm_load_at(native[2], 3, 1, struct_offset.inode_superblock) && inst_is_tbnz(native[3])
             && inst_get_tbnz_rt(native[3]) == 2 && inst_get_tbnz_bit(native[3]) == 1) {
    call = 8;
    call_target = kallsyms_lookup_name_by_suffix("__inode_permission2");
    if (!call_target)
      return -ENOENT;
  } else
    return -EOPNOTSUPP;
  if (!nm_code_matches((uintptr_t)&src[call] + inst_get_bl_label(src[call]), call_target,
                       kallsyms_lookup_name("_stext"), kallsyms_lookup_name("_etext")))
    return -EOPNOTSUPP;
  struct_offset.permission_abi = 0;
  return 0;
}
