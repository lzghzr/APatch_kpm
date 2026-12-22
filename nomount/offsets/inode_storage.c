/* SPDX-License-Identifier: GPL-2.0-or-later */
struct nm_initial_fops_probe {
  uintptr_t open;
  uintptr_t start;
  uintptr_t code_end;
  uintptr_t end;
};

// 初始化器写入i_fop的对象可以没有可查的C局部变量名；核对其已知open槽。
static bool nm_initial_fops_matches(uintptr_t table, const struct nm_initial_fops_probe* probe) {
  int size = struct_offset.file_ops_size, open = struct_offset.fop_open;
  if (!probe || !probe->open || !table || table % sizeof(void*) || size <= 0 || size > 4096 || size % 8 || open < 0
      || open % 8 || open > size - (int)sizeof(void*) || probe->end <= probe->start
      || (unsigned int)size > probe->end - probe->start || table < probe->start
      || table > probe->end - (unsigned int)size)
    return false;
  uintptr_t callback = *(const uintptr_t*)(table + open);
  return nm_code_matches(callback, probe->open, probe->start, probe->code_end);
}

// inode_init_always首21条仍以x1为inode；跟踪ADRP/ADD/STR，并核对原表身份或open回调。
static int nm_probe_inode_storage(const uint32_t* src, uintptr_t no_open, const struct nm_initial_fops_probe* probe,
                                  int* data) {
  if (!no_open && !probe)
    return -ENOENT;
  uintptr_t addresses[32] = {0};
  int mapping = -1;
  for (unsigned int i = 0; i < 21; i++) {
    uint32_t inst = src[i];
    if (nm_rule_entry_save(inst)) {
      if (inst_is_add_imm(inst))
        addresses[29] = 0;
      else if (inst_is_str_imm9(inst))
        addresses[18] = 0;
      continue;
    }
    if (inst_is_adrp(inst) && inst_get_adrp_rd(inst) != 1 && inst_get_adrp_rd(inst) != 31) {
      addresses[inst_get_adrp_rd(inst)] = ((uintptr_t)&src[i] & ~(uintptr_t)4095) + inst_get_adrp_label(inst);
    } else if (inst_is_add_imm(inst) && inst_get_add_imm_sf(inst) && inst_get_add_imm_rd(inst) != 1
               && inst_get_add_imm_rd(inst) != 31) {
      int rd = inst_get_add_imm_rd(inst), rn = inst_get_add_imm_rn(inst), imm = inst_get_add_imm_imm(inst);
      if (rn == 1 && rd >= 19 && rd <= 28) {
        if (mapping >= 0 && mapping != imm)
          return -EINVAL;
        mapping = imm;
      }
      addresses[rd] = addresses[rn] ? addresses[rn] + imm : 0;
    } else if (inst_is_str_imm(inst) && !bit(inst, 26) && inst_get_str_imm_rn(inst) == 1) {
      uintptr_t table = addresses[inst_get_str_imm_rt(inst)];
      int file_ops = inst_get_str_imm_imm(inst);
      if (inst_get_str_imm_size(inst) == 3
          && (no_open ? table == no_open
                      : mapping == file_ops + sizeof(struct nm_inode_file_locks)
                            && nm_initial_fops_matches(table, probe))) {
        if (mapping != file_ops + sizeof(struct nm_inode_file_locks))
          return -EINVAL;
        *data = mapping;
        return file_ops;
      }
    } else if (inst_is_ldr_imm(inst) && !bit(inst, 26) && inst_get_ldr_imm_opc(inst) == 1
               && inst_get_ldr_imm_rt(inst) != 1) {
      addresses[inst_get_ldr_imm_rt(inst)] = 0;
    } else if (inst_is_mov_reg(inst) && inst_get_mov_reg_rd(inst) != 1) {
      addresses[inst_get_mov_reg_rd(inst)] = 0;
    } else if (inst_is_movz_imm(inst) && inst_get_movz_imm_rd(inst) != 1) {
      addresses[inst_get_movz_imm_rd(inst)] = 0;
    } else {
      return -EOPNOTSUPP;
    }
  }
  return -ENOENT;
}

static int nm_find_inode_storage(const uint32_t* src, uintptr_t no_open, int* data) {
  return nm_probe_inode_storage(src, no_open, NULL, data);
}

static bool nm_vfs_frame_save(uint32_t inst) {
  if (nm_rule_entry_save(inst))
    return true;
  if (inst_is_paciasp(inst))
    return true;
  if (inst_is_sub_imm(inst) && inst_get_sub_imm_sf(inst) && inst_get_sub_imm_rn(inst) == 31
      && inst_get_sub_imm_rd(inst) == 31 && inst_get_sub_imm_imm(inst) > 0 && inst_get_sub_imm_imm(inst) <= 160
      && inst_get_sub_imm_imm(inst) % 16 == 0)
    return true;
  return inst_is_add_imm(inst) && inst_get_add_imm_sf(inst) && inst_get_add_imm_rn(inst) == 31
         && inst_get_add_imm_rd(inst) == 29 && inst_get_add_imm_imm(inst) <= 160
         && inst_get_add_imm_imm(inst) % 16 == 0;
}

// 新初始化器先将inode保存到x19，或者先写fop再建立mapping；共用声明中i_data紧随fop/flctx。
// 只在已核对的新前缀中使用该连续片段；旧入口仍保留显式mapping交叉检查。
static int nm_probe_saved_inode_storage(const uint32_t* src, uintptr_t no_open,
                                        const struct nm_initial_fops_probe* probe, int* data) {
  uintptr_t addresses[32] = {0};
  bool inode[32] = {0};
  inode[1] = true;
  unsigned int first = inst_is_paciasp(src[0]) ? 1 : 0;
  for (unsigned int i = first; i < first + 20; i++) {
    uint32_t inst = src[i];
    if (nm_rule_entry_save(inst)) {
      if (inst_is_add_imm(inst)) {
        addresses[29] = 0;
        inode[29] = false;
      } else if (inst_is_str_imm9(inst)) {
        addresses[18] = 0;
        inode[18] = false;
      }
      continue;
    }
    if (inst_is_adrp(inst) && inst_get_adrp_rd(inst) != 31 && !inode[inst_get_adrp_rd(inst)]) {
      addresses[inst_get_adrp_rd(inst)] = ((uintptr_t)&src[i] & ~(uintptr_t)4095) + inst_get_adrp_label(inst);
    } else if (inst_is_mov_reg(inst) && inst_get_mov_reg_sf(inst) && inst_get_mov_reg_rd(inst) != 31) {
      int rd = inst_get_mov_reg_rd(inst), rm = inst_get_mov_reg_rm(inst);
      inode[rd] = inode[rm];
      addresses[rd] = addresses[rm];
    } else if (inst_is_add_imm(inst) && inst_get_add_imm_sf(inst) && inst_get_add_imm_rd(inst) != 31
               && !inode[inst_get_add_imm_rd(inst)]) {
      int rd = inst_get_add_imm_rd(inst), rn = inst_get_add_imm_rn(inst);
      addresses[rd] = addresses[rn] ? addresses[rn] + inst_get_add_imm_imm(inst) : 0;
    } else if (inst_is_str_imm(inst) && !bit(inst, 26) && inode[inst_get_str_imm_rn(inst)]) {
      uintptr_t table = addresses[inst_get_str_imm_rt(inst)];
      int offset = inst_get_str_imm_imm(inst);
      if (table && inst_get_str_imm_size(inst) == 3 && offset >= sizeof(struct nm_inode_file_locks)
          && (no_open ? table == no_open : nm_initial_fops_matches(table, probe))) {
        *data = offset + sizeof(struct nm_inode_file_locks);
        return offset;
      }
    } else if (inst_is_ldr_imm(inst) && !bit(inst, 26) && inst_get_ldr_imm_opc(inst) == 1
               && !inode[inst_get_ldr_imm_rt(inst)] && inst_get_ldr_imm_rt(inst) != 31) {
      addresses[inst_get_ldr_imm_rt(inst)] = 0;
    } else if (inst_is_movz_imm(inst) && inst_get_movz_imm_rd(inst) != 31
               && (!inode[inst_get_movz_imm_rd(inst)] || (inst_get_movz_imm_rd(inst) == 1 && inode[19]))) {
      int rd = inst_get_movz_imm_rd(inst);
      inode[rd] = false;
      addresses[rd] = 0;
    } else
      return -EOPNOTSUPP;
  }
  return -ENOENT;
}

// 原生整对象memset的内联形态：验证连续零覆盖和随后的初始化，不把单个最高成员当sizeof。
static int nm_find_mapping_clear_size(const uint32_t* src) {
  int size = nm_find_complete_object_size(src, 8, 0, kallsyms_lookup_name("memset"), 0, 8);
  if (size >= 0 || size == -EINVAL)
    return size;
  if (inst_is_paciasp(src[0])) {
    for (unsigned i = 1; i <= 4; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_move(src[5], 19, 0))
      return -EOPNOTSUPP;
    unsigned int covered = 0;
    for (unsigned i = 6; i <= 19; i++) {
      uint32_t inst = src[i];
      if (inst_is_stp(inst) && !bit(inst, 26) && inst_get_stp_size(inst) == 2 && inst_get_stp_mode(inst) == 2
          && inst_get_stp_rn(inst) == 0 && inst_get_stp_rt(inst) == 31 && inst_get_stp_rt2(inst) == 31) {
        int offset = inst_get_stp_imm(inst);
        if (offset < 0 || offset % 8 || offset > 240)
          return -EINVAL;
        covered |= 3U << (offset / 8);
      } else if (nm_store(inst, 3, 0) && inst_get_str_imm_rt(inst) == 31) {
        int offset = inst_get_str_imm_imm(inst);
        if (offset % 8 || offset > 248)
          return -EINVAL;
        covered |= 1U << (offset / 8);
      } else
        return -EOPNOTSUPP;
    }
    // 0..223完整清零，后续首先保存对象，再初始化内部锁地址。
    if (!nm_move(src[20], 20, 0) || !inst_is_movz_imm(src[21]) || inst_get_movz_imm_sf(src[21])
        || inst_get_movz_imm_hw(src[21]) || inst_get_movz_imm_rd(src[21]) != 8
        || inst_get_movz_imm_imm16(src[21]) != 33)
      return -EOPNOTSUPP;
    for (unsigned i = 22; i <= 23; i++) {
      uint32_t inst = src[i];
      if (!inst_is_str_imm9(inst) || bit(inst, 26) || inst_get_str_imm9_size(inst) != 3
          || inst_get_str_imm9_mode(inst) != 3 || inst_get_str_imm9_rt(inst) != 31
          || inst_get_str_imm9_rn(inst) != (i == 22 ? 0 : 20) || inst_get_str_imm9_imm9(inst) != (i == 22 ? 56 : 168))
        return -EOPNOTSUPP;
      covered |= 1U << (i == 22 ? 7 : 21);
    }
    if (covered != 0x0fffffffU || !nm_store_at(src[24], 2, 8, 19, 12) || !nm_store_at(src[25], 3, 31, 19, 16)
        || !inst_is_bl(src[26])
        || (uintptr_t)&src[26] + inst_get_bl_label(src[26]) != kallsyms_lookup_name("__init_rwsem"))
      return -EINVAL;
    return 28 * sizeof(u64);
  }
  // GCC将160字节memset与首个锁常量构造交错；从入口到首次调用完整匹配。
  if (!nm_rule_entry_save(src[0]) || !inst_is_adrp(src[1]) || inst_get_adrp_rd(src[1]) != 2 || !inst_is_adrp(src[2])
      || inst_get_adrp_rd(src[2]) != 1 || !nm_rule_entry_save(src[3]) || !nm_rule_entry_save(src[4])
      || !nm_move(src[5], 19, 0) || !nm_pair_store_at(src[6], 31, 31, 0, 0) || !inst_is_movz_imm(src[7])
      || inst_get_movz_imm_sf(src[7]) || inst_get_movz_imm_rd(src[7]) || inst_get_movz_imm_hw(src[7])
      || inst_get_movz_imm_imm16(src[7]) != 32 || !nm_add_at(src[8], 2, 2, inst_get_add_imm_imm(src[8]))
      || !inst_is_movk_imm(src[9]) || inst_get_movk_imm_sf(src[9]) || inst_get_movk_imm_rd(src[9])
      || inst_get_movk_imm_hw(src[9]) != 1 || inst_get_movk_imm_imm16(src[9]) != 0x218
      || !nm_add_at(src[10], 1, 1, inst_get_add_imm_imm(src[10])) || !nm_store_at(src[11], 2, 0, 19, 8)
      || !nm_add_at(src[12], 2, 2, 264) || !nm_add_at(src[13], 0, 19, 40))
    return -EOPNOTSUPP;
  for (unsigned i = 14; i <= 22; i++)
    if (!nm_pair_store_at(src[i], 31, 31, 19, (i - 13) * 16))
      return -EOPNOTSUPP;
  if (!inst_is_bl(src[23]) || (uintptr_t)&src[23] + inst_get_bl_label(src[23]) != kallsyms_lookup_name("__init_rwsem"))
    return -EOPNOTSUPP;
  return 10 * 2 * sizeof(u64);
}

static int calculate_function_inode_offsets(void) {
  const uint32_t* clear = (const void*)kallsyms_lookup_name_by_suffix("address_space_init_once");
  const uint32_t* init = (const void*)kallsyms_lookup_name_by_suffix("inode_init_always");
  const uint32_t* attr = (const void*)kallsyms_lookup_name_by_suffix("generic_fillattr");
  uintptr_t no_open = kallsyms_lookup_name("inode_init_always.no_open_fops");
  if (!no_open)
    no_open = kallsyms_lookup_name_by_suffix("no_open_fops");
  if (!clear || !init || !attr) {
    nm_log_error("layout: inode storage anchor unavailable\n");
    return -ENOENT;
  }
  int data = -1, file_ops;
  bool saved_inode = inst_is_paciasp(init[0]) || nm_move(init[3], 19, 1)
                     || (!inst_is_str_imm9(init[0]) && nm_move(init[6], 19, 1))
                     || (inst_is_str_imm9(init[0]) && inst_is_adrp(init[6]) && inst_get_adrp_rd(init[6]) == 10);
  if (no_open) {
    file_ops = saved_inode ? nm_probe_saved_inode_storage(init, no_open, NULL, &data)
                           : nm_find_inode_storage(init, no_open, &data);
  } else {
    struct nm_initial_fops_probe probe = {kallsyms_lookup_name_by_suffix("no_open"), kallsyms_lookup_name("_stext"),
                                          kallsyms_lookup_name("_etext"), kallsyms_lookup_name("_end")};
    if (!probe.end)
      probe.end = kallsyms_lookup_name("__end_rodata");
    if (!probe.open || !probe.start || probe.end <= probe.start) {
      nm_log_error("layout: inode initial file table interval unavailable\n");
      return -ENOENT;
    }
    // 链接器的绝对_etext可能保留链接地址；只采用已重定位的只读段起点作代码上界。
    if (probe.code_end <= probe.start || probe.code_end > probe.end) {
      probe.code_end = kallsyms_lookup_name("__start_rodata");
      if (probe.code_end <= probe.start || probe.code_end > probe.end) {
        nm_log_error("layout: inode code boundary symbol shape unsupported\n");
        return -ENOENT;
      }
    }
    file_ops = saved_inode ? nm_probe_saved_inode_storage(init, 0, &probe, &data)
                           : nm_probe_inode_storage(init, 0, &probe, &data);
    if (file_ops >= 0)
      nm_log_info("layout: inode initial file table identified by open callback\n");
  }
  if (file_ops < 0) {
    nm_log_error("layout: inode initializer pattern or geometry rejected (%d)\n", file_ops);
    return file_ops;
  }
  int size = nm_find_mapping_clear_size(clear);
  int first = nm_find_kstat_prefix(attr);
  if (file_ops < 0 || size < 0 || first < 0)
    return file_ops < 0 ? file_ops : size < 0 ? size : first;
  int destination =
      first ? offsetof(struct nm_kstat_inode_first_blocks, blocks) : offsetof(struct nm_kstat_blocks, blocks);
  int blocks = nm_scalar_copy(attr, 36, 3, destination);
  if (data < 0 || data > 0x7fff || file_ops > 0x7fff || blocks < 0 || blocks > 0x7fff)
    return -EINVAL;
  struct_offset.inode_file_ops = file_ops;
  struct_offset.inode_data = data;
  struct_offset.inode_data_size = size;
  struct_offset.inode_times_layout = NM_TIMESPEC;
  struct_offset.inode_blocks = blocks;
  struct_offset.kstat_inode_first = first;
  nm_log_info("layout: inode fop=%d data=%d/%d blocks=%d kstat_first=%d\n", file_ops, data, size, blocks, first);
  return 0;
}
