/* SPDX-License-Identifier: GPL-2.0-or-later */
// 本阶段锚点均在入口参数被改写或调用前匹配，不跟踪函数后半部。
// full_name_hash 的入口以名字和长度寄存器区分两参／三参，不按内核版本选择。
static int nm_find_name_hash_arguments(const uint32_t* src) {
  if (inst_is_paciasp(src[0]))
    src++;
  if (inst_is_movz_imm(src[0]) && inst_get_movz_imm_sf(src[0]) && inst_get_movz_imm_rd(src[0]) == 2
      && !inst_get_movz_imm_hw(src[0]) && !inst_get_movz_imm_imm16(src[0]) && inst_is_subs_imm(src[1])
      && !inst_get_subs_imm_sf(src[1]) && inst_get_subs_imm_rn(src[1]) == 1 && inst_get_subs_imm_rd(src[1]) == 31
      && !inst_get_subs_imm_sh(src[1]) && inst_get_subs_imm_imm12(src[1]) == 7 && nm_load(src[2], 3, 0)
      && inst_get_ldr_imm_rt(src[2]) == 3 && !inst_get_ldr_imm_imm(src[2]) && inst_is_b_cond(src[3])
      && inst_get_b_cond_cond(src[3]) == 9 && inst_get_b_cond_imm19(src[3]) > 0)
    return 2;
  if (inst_is_cbz(src[0]) && !inst_get_cbz_sf(src[0]) && inst_get_cbz_rt(src[0]) == 2 && inst_get_cbz_imm19(src[0]) >= 6
      && inst_is_ubfm(src[1]) && !inst_get_ubfm_sf(src[1]) && !inst_get_ubfm_n(src[1]) && inst_get_ubfm_rn(src[1]) == 2
      && inst_get_ubfm_rd(src[1]) == 8 && inst_get_ubfm_immr(src[1]) == 29 && inst_get_ubfm_imms(src[1]) == 28
      && inst_is_mov_reg(src[2]) && inst_get_mov_reg_sf(src[2]) && inst_get_mov_reg_rd(src[2]) == 9
      && inst_get_mov_reg_rm(src[2]) == 31 && nm_load(src[3], 3, 1) && inst_get_ldr_imm_rt(src[3]) == 10
      && !inst_get_ldr_imm_imm(src[3]) && inst_is_subs_imm(src[4]) && !inst_get_subs_imm_sf(src[4])
      && inst_get_subs_imm_rn(src[4]) == 2 && inst_get_subs_imm_rd(src[4]) == 2 && !inst_get_subs_imm_sh(src[4])
      && inst_get_subs_imm_imm12(src[4]) == 8 && inst_is_b_cond(src[5]) && inst_get_b_cond_cond(src[5]) == 3
      && inst_get_b_cond_imm19(src[5]) > 0)
    return 3;
  // 三参hash：GCC先检查长度；Clang先将哈希清零，入口盐值x0保留到后续混合。
  if (inst_is_cbz(src[0]) && !inst_get_cbz_sf(src[0]) && inst_get_cbz_rt(src[0]) == 2 && inst_get_cbz_label(src[0]) > 20
      && inst_is_subs_imm(src[1]) && !inst_get_subs_imm_sf(src[1]) && inst_get_subs_imm_rd(src[1]) == 31
      && inst_get_subs_imm_rn(src[1]) == 2 && inst_get_subs_imm_imm(src[1]) == 7 && nm_load(src[2], 3, 1)
      && inst_get_ldr_imm_rt(src[2]) == 4 && !inst_get_ldr_imm_imm(src[2]) && inst_is_b_cond(src[3])
      && inst_get_b_cond_cond(src[3]) == 9 && inst_get_b_cond_label(src[3]) > 4)
    return 3;
  if (inst_is_mov_reg(src[0]) && inst_get_mov_reg_sf(src[0]) && inst_get_mov_reg_rd(src[0]) == 8
      && inst_get_mov_reg_rm(src[0]) == 31 && inst_is_cbz(src[1]) && !inst_get_cbz_sf(src[1])
      && inst_get_cbz_rt(src[1]) == 2 && inst_get_cbz_label(src[1]) > 16 && inst_is_ubfm(src[2])
      && !inst_get_ubfm_sf(src[2]) && !inst_get_ubfm_n(src[2]) && inst_get_ubfm_rd(src[2]) == 9
      && inst_get_ubfm_rn(src[2]) == 2 && inst_get_ubfm_immr(src[2]) == 29 && inst_get_ubfm_imms(src[2]) == 28) {
    bool padded = src[3] == 0xd503201fU;
    unsigned int load = padded ? 4 : (nm_load(src[3], 3, 1) ? 3 : 4);
    unsigned int sub = padded ? 6 : (load == 3 ? 4 : 3), branch = padded ? 7 : 5;
    if ((!padded || src[5] == 0xd503201fU) && nm_load(src[load], 3, 1) && inst_get_ldr_imm_rt(src[load]) == 10
        && !inst_get_ldr_imm_imm(src[load]) && inst_is_subs_imm(src[sub]) && !inst_get_subs_imm_sf(src[sub])
        && inst_get_subs_imm_rd(src[sub]) == 2 && inst_get_subs_imm_rn(src[sub]) == 2
        && inst_get_subs_imm_imm(src[sub]) == 8 && inst_is_b_cond(src[branch]) && inst_get_b_cond_cond(src[branch]) == 3
        && inst_get_b_cond_label(src[branch]) > 4)
      return 3;
  }
  return -EOPNOTSUPP;
}

// 共同片段无需另算偏移；用原生入口核对 path.mnt/dentry 与 dentry.d_inode。
static bool nm_rule_entry_save(uint32_t inst) {
  return (inst_is_stp(inst) && !bit(inst, 26) && inst_get_stp_size(inst) == 2 && inst_get_stp_rn(inst) == 31
          && (inst_get_stp_mode(inst) == 2 || inst_get_stp_mode(inst) == 3))
         || (inst_is_add_imm(inst) && inst_get_add_imm_sf(inst) && inst_get_add_imm_rn(inst) == 31
             && inst_get_add_imm_rd(inst) == 29 && !inst_get_add_imm_imm(inst))
         || (nm_store(inst, 3, 31))
         || (inst_is_str_imm9(inst) && !bit(inst, 26) && inst_get_str_imm9_size(inst) == 3
             && inst_get_str_imm9_rn(inst) == 18 && inst_get_str_imm9_rt(inst) == 30
             && inst_get_str_imm9_mode(inst) == 1 && inst_get_str_imm9_imm9(inst) == 8);
}

static int nm_check_rule_prefixes(const uint32_t* open, const uint32_t* vfs) {
  if (inst_is_paciasp(open[0]))
    open++;
  if (inst_is_paciasp(vfs[0]))
    vfs++;
  bool mount = false;
  for (unsigned int i = 0; i < 5; i++) {
    if (nm_load(open[i], 3, 0) && inst_get_ldr_imm_rt(open[i]) != 0
        && inst_get_ldr_imm_imm(open[i]) == offsetof(struct nm_path, mnt)) {
      mount = true;
      break;
    }
    if (!nm_rule_entry_save(open[i]))
      break;
  }
  if (!mount)
    return -EOPNOTSUPP;
  for (unsigned int i = 0; i < 10; i++) {
    if (i + 4 < 10 && inst_is_mov_reg(vfs[i]) && inst_get_mov_reg_sf(vfs[i]) && inst_get_mov_reg_rd(vfs[i]) == 20
        && !inst_get_mov_reg_rm(vfs[i]) && inst_is_mov_reg(vfs[i + 1]) && inst_get_mov_reg_sf(vfs[i + 1])
        && inst_get_mov_reg_rd(vfs[i + 1]) == 19 && inst_get_mov_reg_rm(vfs[i + 1]) == 1 && nm_load(vfs[i + 2], 3, 0)
        && !inst_get_ldr_imm_rt(vfs[i + 2]) && inst_get_ldr_imm_imm(vfs[i + 2]) == offsetof(struct nm_path, dentry)
        && nm_load(vfs[i + 3], 2, 1) && inst_get_ldr_imm_rt(vfs[i + 3]) == 4 && nm_load(vfs[i + 4], 3, 0)
        && inst_get_ldr_imm_rt(vfs[i + 4]) == 1
        && inst_get_ldr_imm_imm(vfs[i + 4]) == offsetof(struct nm_dentry_head, d_inode))
      return 0;
    if (i + 6 < 10 && inst_is_ldp(vfs[i]) && !bit(vfs[i], 26) && inst_get_ldp_size(vfs[i]) == 2
        && !inst_get_ldp_rn(vfs[i]) && inst_get_ldp_rt(vfs[i]) == 10 && inst_get_ldp_rt2(vfs[i]) == 9
        && inst_get_ldp_mode(vfs[i]) == 2 && !inst_get_ldp_imm(vfs[i]) && inst_is_mov_reg(vfs[i + 1])
        && inst_get_mov_reg_sf(vfs[i + 1]) && inst_get_mov_reg_rd(vfs[i + 1]) == 8
        && inst_get_mov_reg_rm(vfs[i + 1]) == 1 && inst_is_mov_reg(vfs[i + 2]) && inst_get_mov_reg_sf(vfs[i + 2])
        && inst_get_mov_reg_rd(vfs[i + 2]) == 2 && inst_get_mov_reg_rm(vfs[i + 2]) == 31 && inst_is_stp(vfs[i + 3])
        && !bit(vfs[i + 3], 26) && inst_get_stp_size(vfs[i + 3]) == 2 && inst_get_stp_rn(vfs[i + 3]) == 1
        && inst_get_stp_mode(vfs[i + 3]) == 2 && inst_get_stp_rt(vfs[i + 3]) == 10 && inst_get_stp_rt2(vfs[i + 3]) == 9
        && inst_get_stp_imm(vfs[i + 3]) == struct_offset.file_inode_ops - sizeof(struct nm_path)
        && nm_load(vfs[i + 4], 3, 0) && inst_get_ldr_imm_rt(vfs[i + 4]) == 9
        && inst_get_ldr_imm_imm(vfs[i + 4]) == offsetof(struct nm_path, dentry) && inst_is_mov_reg(vfs[i + 5])
        && inst_get_mov_reg_sf(vfs[i + 5]) && !inst_get_mov_reg_rd(vfs[i + 5]) && inst_get_mov_reg_rm(vfs[i + 5]) == 8
        && nm_load(vfs[i + 6], 3, 9) && inst_get_ldr_imm_rt(vfs[i + 6]) == 1
        && inst_get_ldr_imm_imm(vfs[i + 6]) == offsetof(struct nm_dentry_head, d_inode))
      return 0;
    if (nm_rule_entry_save(vfs[i])
        || (inst_is_mov_reg(vfs[i]) && inst_get_mov_reg_sf(vfs[i]) && inst_get_mov_reg_rd(vfs[i]) == 3
            && inst_get_mov_reg_rm(vfs[i]) == 2))
      continue;
    break;
  }
  // 两种旧path_open入口；已验证的分支保持dentry及保存的path/file来源。
  if (nm_rule_entry_save(vfs[0]) && nm_rule_entry_save(vfs[2]) && nm_rule_entry_save(vfs[3])) {
    bool clang = nm_rule_entry_save(vfs[1]) && nm_move(vfs[4], 21, 0)
                 && nm_load_at(vfs[5], 0, 0, offsetof(struct nm_path, dentry)) && nm_move(vfs[6], 19, 2)
                 && nm_move(vfs[7], 20, 1);
    bool gcc = nm_move(vfs[1], 3, 2) && nm_move(vfs[4], 19, 1) && nm_move(vfs[5], 20, 0)
               && nm_load_at(vfs[6], 1, 0, offsetof(struct nm_path, dentry));
    if (clang) {
      // 字节标志与错误指针检查发生在path复制之前，不跨其调用。
      if (!nm_load(vfs[8], 0, 0) || inst_get_ldr_imm_rt(vfs[8]) != 8 || inst_get_ldr_imm_imm(vfs[8]) != 3
          || !inst_is_tbnz(vfs[9]) || inst_get_tbnz_rt(vfs[9]) != 8 || inst_get_tbnz_bit(vfs[9]) != 2
          || inst_get_tbnz_label(vfs[9]) <= 4 || !inst_is_adds_imm(vfs[10]) || !inst_get_adds_imm_sf(vfs[10])
          || inst_get_adds_imm_rd(vfs[10]) != 31 || inst_get_adds_imm_rn(vfs[10]) != 0
          || inst_get_adds_imm_imm(vfs[10]) != 4095 || !inst_is_b_cond(vfs[11]) || inst_get_b_cond_cond(vfs[11]) != 2
          || inst_get_b_cond_label(vfs[11]) <= 4 || !inst_is_ldp(vfs[12]) || bit(vfs[12], 26)
          || inst_get_ldp_size(vfs[12]) != 2 || inst_get_ldp_mode(vfs[12]) != 2 || inst_get_ldp_rn(vfs[12]) != 21
          || inst_get_ldp_rt(vfs[12]) != 9 || inst_get_ldp_rt2(vfs[12]) != 8 || inst_get_ldp_imm(vfs[12])
          || !nm_zero64(vfs[13], 2) || !nm_move(vfs[14], 3, 19)
          || !nm_pair_store_at(vfs[15], 9, 8, 20, struct_offset.file_inode_ops - sizeof(struct nm_path))
          || !nm_load_at(vfs[16], 1, 0, offsetof(struct nm_dentry_head, d_inode)) || !nm_move(vfs[17], 0, 20))
        return -EOPNOTSUPP;
      return 0;
    }
    if (gcc) {
      if (!nm_load(vfs[7], 2, 19) || inst_get_ldr_imm_rt(vfs[7]) != 2 || !nm_load(vfs[8], 2, 1)
          || inst_get_ldr_imm_rt(vfs[8]) || inst_get_ldr_imm_imm(vfs[8]) || !inst_is_tbnz(vfs[9])
          || inst_get_tbnz_rt(vfs[9]) || inst_get_tbnz_bit(vfs[9]) != 26 || inst_get_tbnz_label(vfs[9]) <= 4
          || !inst_is_adds_imm(vfs[10]) || !inst_get_adds_imm_sf(vfs[10]) || inst_get_adds_imm_rd(vfs[10]) != 31
          || inst_get_adds_imm_rn(vfs[10]) != 1 || inst_get_adds_imm_imm(vfs[10]) != 4096 || !nm_move32(vfs[11], 0, 1)
          || !inst_is_b_cond(vfs[12]) || inst_get_b_cond_cond(vfs[12]) != 8 || inst_get_b_cond_label(vfs[12]) <= 4
          || !inst_is_ldp(vfs[13]) || bit(vfs[13], 26) || inst_get_ldp_size(vfs[13]) != 2
          || inst_get_ldp_mode(vfs[13]) != 2 || inst_get_ldp_rn(vfs[13]) != 20 || inst_get_ldp_rt(vfs[13]) != 4
          || inst_get_ldp_rt2(vfs[13]) != 5 || inst_get_ldp_imm(vfs[13])
          || !nm_pair_store_at(vfs[14], 4, 5, 19, struct_offset.file_inode_ops - sizeof(struct nm_path))
          || !nm_move(vfs[15], 0, 19) || !nm_zero64(vfs[16], 2)
          || !nm_load_at(vfs[17], 1, 1, offsetof(struct nm_dentry_head, d_inode)))
        return -EOPNOTSUPP;
      return 0;
    }
  }
  return -EOPNOTSUPP;
}

static int calculate_function_rule_layout(void) {
  const uint32_t* hash = (const void*)kallsyms_lookup_name_by_suffix("full_name_hash");
  if (!hash)
    return -ENOENT;
  int count = nm_find_name_hash_arguments(hash);
  if (count < 0)
    return count;
  const uint32_t* open = (const void*)kallsyms_lookup_name_by_suffix("dentry_open");
  const uint32_t* vfs = (const void*)kallsyms_lookup_name_by_suffix("vfs_open");
  if (!open || !vfs)
    return -ENOENT;
  int rc = nm_check_rule_prefixes(open, vfs);
  if (rc)
    return rc;
  struct_offset.name_hash_args = count;
  nm_log_info("layout: full_name_hash arguments=%d\n", count);
  return 0;
}
