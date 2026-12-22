/* SPDX-License-Identifier: GPL-2.0-or-later */
// generic_fillattr 的参数须保持为 inode/stat；未知指令可能有隐式目的寄存器。
static bool nm_scalar_copy_step(uint32_t inst) {
  if (inst_is_ldr_imm(inst) && !bit(inst, 26) && inst_get_ldr_imm_opc(inst) == 1)
    return inst_get_ldr_imm_rt(inst) != 0 && inst_get_ldr_imm_rt(inst) != 1;
  if (inst_is_str_imm(inst) && !bit(inst, 26))
    return true;
  if (inst_is_ldp(inst) && !bit(inst, 26) && inst_get_ldp_mode(inst) == 2)
    return inst_get_ldp_rt(inst) != 0 && inst_get_ldp_rt(inst) != 1 && inst_get_ldp_rt2(inst) != 0
           && inst_get_ldp_rt2(inst) != 1;
  if (inst_is_stp(inst) && !bit(inst, 26) && inst_get_stp_mode(inst) == 2)
    return true;
  if (inst_is_add_imm(inst))
    return inst_get_add_imm_rd(inst) != 0 && inst_get_add_imm_rd(inst) != 1;
  if (inst_is_movz_imm(inst))
    return inst_get_movz_imm_rd(inst) != 0 && inst_get_movz_imm_rd(inst) != 1;
  if (inst_is_lslv(inst))
    return inst_get_lslv_rd(inst) != 0 && inst_get_lslv_rd(inst) != 1;
  return false;
}

static int nm_scalar_copy(const uint32_t* src, unsigned int count, int size, int destination) {
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i + 1 < count; i++) {
    if (nm_load(src[i], size, 0) && nm_store(src[i + 1], size, 1) && inst_get_ldr_imm_rt(src[i]) != 1
        && inst_get_ldr_imm_rt(src[i]) == inst_get_str_imm_rt(src[i + 1])
        && inst_get_str_imm_imm(src[i + 1]) == destination)
      return inst_get_ldr_imm_imm(src[i]);
    if (!nm_scalar_copy_step(src[i]))
      break;
  }
  return -ENOENT;
}

static int nm_find_kstat_prefix(const uint32_t* src) {
  if (inst_is_paciasp(src[0]))
    src++;
  unsigned int count = nm_load(src[0], 3, 0) && inst_get_ldr_imm_rt(src[0]) == 7 && inst_is_add_imm(src[1]) ? 20 : 18;
  bool first = nm_scalar_copy(src, count, 1, offsetof(struct nm_kstat_inode_first, mode))
                   == offsetof(struct nm_inode_owner_prefix, i_mode)
               && nm_scalar_copy(src, count, 2, offsetof(struct nm_kstat_inode_first, uid))
                      == offsetof(struct nm_inode_owner_prefix, i_uid)
               && nm_scalar_copy(src, count, 2, offsetof(struct nm_kstat_inode_first, gid))
                      == offsetof(struct nm_inode_owner_prefix, i_gid);
  bool mask = nm_scalar_copy(src, count, 1, offsetof(struct nm_kstat_prefix, mode))
                  == offsetof(struct nm_inode_owner_prefix, i_mode)
              && nm_scalar_copy(src, count, 2, offsetof(struct nm_kstat_prefix, uid))
                     == offsetof(struct nm_inode_owner_prefix, i_uid)
              && nm_scalar_copy(src, count, 2, offsetof(struct nm_kstat_prefix, gid))
                     == offsetof(struct nm_inode_owner_prefix, i_gid);
  return first != mask ? first : -EOPNOTSUPP;
}

static int nm_find_file_objects(const uint32_t* src) {
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i + 1 < 16; i++) {
    if (nm_load(src[i], 3, 0) && nm_load(src[i + 1], 3, inst_get_ldr_imm_rt(src[i]))
        && inst_get_ldr_imm_imm(src[i + 1]) == offsetof(struct nm_file_ops_head, llseek)) {
      int offset = inst_get_ldr_imm_imm(src[i]);
      return offset >= offsetof(struct nm_file_inode_ops, f_op) ? offset - offsetof(struct nm_file_inode_ops, f_op)
                                                                : -EINVAL;
    }
    if (nm_argument_changed(src[i], 0))
      break;
  }
  return -ENOENT;
}

static int nm_find_mapping(const uint32_t* src) {
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i + 3 < 8; i++) {
    unsigned int branch = i + 3;
    if (inst_is_movn_imm(src[branch]) && !inst_get_movn_imm_sf(src[branch]) && inst_get_movn_imm_rd(src[branch]) == 2
        && !inst_get_movn_imm_hw(src[branch]) && inst_get_movn_imm_imm16(src[branch]) == 7
        && inst_get_ldr_imm_rt(src[i + 2]) != 2)
      branch++;
    if (branch < 8 && nm_load(src[i], 3, 0) && nm_load(src[i + 1], 3, inst_get_ldr_imm_rt(src[i]))
        && nm_load(src[i + 2], 3, inst_get_ldr_imm_rt(src[i + 1])) && inst_is_cbz(src[branch])
        && inst_get_cbz_sf(src[branch]) && inst_get_cbz_rt(src[branch]) == inst_get_ldr_imm_rt(src[i + 2]))
      return inst_get_ldr_imm_imm(src[i]);
    if (nm_argument_changed(src[i], 0))
      break;
  }
  return -ENOENT;
}

static int nm_find_file_objects_from_iterate(const uint32_t* src) {
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i + 1 < 12; i++) {
    if (inst_is_ldp(src[i]) && inst_get_ldp_size(src[i]) == 2 && inst_get_ldp_mode(src[i]) == 2
        && inst_get_ldp_rn(src[i]) == 0 && inst_get_ldp_rt(src[i]) != 31 && inst_get_ldp_rt2(src[i]) != 31
        && inst_get_ldp_rt(src[i]) != inst_get_ldp_rt2(src[i])) {
      int ops = inst_get_ldp_rt2(src[i]);
      for (unsigned int j = i + 1; j < 12 && j <= i + 4; j++) {
        if (nm_load(src[j], 3, ops))
          return inst_get_ldp_imm(src[i]);
        if (nm_argument_changed(src[j], ops))
          break;
      }
      return -ENOENT;
    }
    // 分开的 f_op／f_inode 加载，中间不得覆盖操作表寄存器。
    if (i + 3 < 12 && nm_load(src[i], 3, 0) && inst_get_ldr_imm_rt(src[i]) != 0 && nm_load(src[i + 1], 3, 0)
        && inst_get_ldr_imm_rt(src[i + 1]) != inst_get_ldr_imm_rt(src[i])
        && inst_get_ldr_imm_imm(src[i]) == inst_get_ldr_imm_imm(src[i + 1]) + offsetof(struct nm_file_inode_ops, f_op)
        && nm_load(src[i + 2], 3, inst_get_ldr_imm_rt(src[i])) && inst_is_cbz(src[i + 3]) && inst_get_cbz_sf(src[i + 3])
        && inst_get_cbz_rt(src[i + 3]) == inst_get_ldr_imm_rt(src[i + 2]))
      return inst_get_ldr_imm_imm(src[i + 1]);
    if (nm_argument_changed(src[i], 0))
      break;
  }
  return -ENOENT;
}

static int nm_find_superblock(const uint32_t* src, int destination) {
  if (inst_is_paciasp(src[0]))
    src++;
  if (nm_load(src[0], 3, 0) && inst_get_ldr_imm_rt(src[0]) == 7 && nm_add_at(src[1], 6, 0, inst_get_add_imm_imm(src[1]))
      && nm_add_at(src[2], 8, 1, offsetof(struct nm_kstat_inode_first_blocks, atime))
      && nm_add_at(src[3], 5, 0, inst_get_add_imm_imm(src[1]) + sizeof(struct nm_timespec))
      && nm_add_at(src[4], 4, 1, offsetof(struct nm_kstat_inode_first_blocks, mtime))
      && nm_add_at(src[5], 3, 0, inst_get_add_imm_imm(src[1]) + 2 * sizeof(struct nm_timespec)) && nm_load(src[6], 2, 7)
      && inst_get_ldr_imm_rt(src[6]) == 7 && inst_get_ldr_imm_imm(src[6]) == offsetof(struct nm_super_head, s_dev)
      && nm_add_at(src[7], 2, 1, offsetof(struct nm_kstat_inode_first_blocks, ctime))
      && nm_store_at(src[8], 2, 7, 1, destination))
    return inst_get_ldr_imm_imm(src[0]);
  for (unsigned int i = 0; i + 2 < 8; i++) {
    unsigned int field = i + 1;
    if (inst_is_add_imm(src[field]) && inst_get_add_imm_sf(src[field]) && !inst_get_add_imm_rn(src[field])
        && inst_get_add_imm_rd(src[field]) != 0 && inst_get_add_imm_rd(src[field]) != 1
        && inst_get_add_imm_rd(src[field]) != inst_get_ldr_imm_rt(src[i]))
      field++;
    if (field + 1 < 8 && nm_load(src[i], 3, 0) && inst_get_ldr_imm_rt(src[i]) != 0 && inst_get_ldr_imm_rt(src[i]) != 1
        && nm_load(src[field], 2, inst_get_ldr_imm_rt(src[i]))
        && inst_get_ldr_imm_imm(src[field]) == offsetof(struct nm_super_head, s_dev)
        && inst_get_ldr_imm_rt(src[field]) != 1 && nm_store(src[field + 1], 2, 1)
        && inst_get_ldr_imm_rt(src[field]) == inst_get_str_imm_rt(src[field + 1])
        && inst_get_str_imm_imm(src[field + 1]) == destination)
      return inst_get_ldr_imm_imm(src[i]);
    if (!nm_scalar_copy_step(src[i]))
      break;
  }
  return -ENOENT;
}

static int nm_find_nlink(const uint32_t* src, unsigned int count) {
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i < count; i++) {
    if (nm_load(src[i], 2, 0))
      return inst_get_ldr_imm_imm(src[i]);
    if (nm_argument_changed(src[i], 0))
      break;
  }
  // set_nlink 的非零输入分支跳过 clear_nlink 调用；沿该边 x0 保持为入口 inode。
  if (count >= 8 && nm_rule_entry_save(src[0]) && inst_is_mov_reg(src[1]) && inst_get_mov_reg_sf(src[1])
      && inst_get_mov_reg_rd(src[1]) == 2 && !inst_get_mov_reg_rm(src[1]) && inst_is_add_imm(src[2])
      && inst_get_add_imm_sf(src[2]) && inst_get_add_imm_rn(src[2]) == 31 && inst_get_add_imm_rd(src[2]) == 29
      && !inst_get_add_imm_imm(src[2]) && inst_is_cbnz(src[3]) && !inst_get_cbnz_sf(src[3])
      && inst_get_cbnz_rt(src[3]) == 1) {
    unsigned int target = 3 + inst_get_cbnz_imm19(src[3]);
    if (target > 3 && target < count && nm_load(src[target], 2, 0) && !inst_get_ldr_imm_rt(src[target]))
      return inst_get_ldr_imm_imm(src[target]);
  }
  return -ENOENT;
}

static int nm_find_dentry_ops(const uint32_t* src) {
  if (inst_is_paciasp(src[0]))
    src++;
  // WARN_ON_ONCE(dentry->d_op) 的 GCC 入口；不穿越其告警分支。
  if (nm_load(src[0], 3, 0) && inst_get_ldr_imm_rt(src[0]) != 0 && inst_get_ldr_imm_rt(src[0]) != 1
      && inst_is_cbz(src[1]) && inst_get_cbz_sf(src[1]) && inst_get_cbz_rt(src[1]) == inst_get_ldr_imm_rt(src[0])
      && inst_get_cbz_imm19(src[1]) > 0)
    return inst_get_ldr_imm_imm(src[0]);
  for (unsigned int i = 0; i + 1 < 16; i++) {
    if (nm_load(src[i], 3, 0) && inst_is_cbnz(src[i + 1]) && inst_get_cbnz_sf(src[i + 1])
        && inst_get_ldr_imm_rt(src[i]) != 0 && inst_get_ldr_imm_rt(src[i]) != 1
        && inst_get_cbnz_rt(src[i + 1]) == inst_get_ldr_imm_rt(src[i])) {
      int offset = inst_get_ldr_imm_imm(src[i]);
      for (unsigned int j = i + 2; j < 16; j++) {
        if (nm_store(src[j], 3, 0) && inst_get_str_imm_rt(src[j]) == 1 && inst_get_str_imm_imm(src[j]) == offset)
          return offset;
        if (nm_argument_changed(src[j], 0) || nm_argument_changed(src[j], 1))
          break;
      }
      return -ENOENT;
    }
    if (nm_argument_changed(src[i], 0) || nm_argument_changed(src[i], 1))
      break;
  }
  return -ENOENT;
}

static int calculate_function_offsets(void) {
  const uint32_t* seek = (const void*)kallsyms_lookup_name("vfs_llseek");
  const uint32_t* mmap = (const void*)kallsyms_lookup_name("generic_file_mmap");
  const uint32_t* iterate = (const void*)kallsyms_lookup_name("iterate_dir");
  const uint32_t* attr = (const void*)kallsyms_lookup_name("generic_fillattr");
  const uint32_t* set = (const void*)kallsyms_lookup_name("set_nlink");
  const uint32_t* inc = (const void*)kallsyms_lookup_name("inc_nlink");
  const uint32_t* dops = (const void*)kallsyms_lookup_name("d_set_d_op");
  if (!seek || !mmap || !iterate || !attr || !set || !inc || !dops)
    return -ENOENT;
  int objects = nm_find_file_objects(seek), mapping = nm_find_mapping(mmap);
  int pair = nm_find_file_objects_from_iterate(iterate);
  nm_log_info("layout: file objects=%d/%d mapping=%d\n", objects, pair, mapping);
  if (objects < 0 || mapping < 0 || objects != pair || objects > 0x7fff || mapping > 0x7fff)
    return -EINVAL;
  struct_offset.file_inode_ops = objects;
  struct_offset.file_mapping = mapping;
  struct_offset.file_layout = NM_FILE_COMMON;
  struct_offset.file_operations = 0;
  struct_offset.file_path = 0;
  struct_offset.fop_io_bias = 0;
  int first = nm_find_kstat_prefix(attr);
  if (first < 0)
    return first;
  int dev_position = first ? offsetof(struct nm_kstat_inode_first, dev) : offsetof(struct nm_kstat_prefix, dev);
  int ino_position = first ? offsetof(struct nm_kstat_inode_first, ino) : offsetof(struct nm_kstat_prefix, ino);
  int size_position = first ? offsetof(struct nm_kstat_inode_first, size) : offsetof(struct nm_kstat_prefix, size);
  int sb = nm_find_superblock(attr, dev_position);
  int ino = nm_scalar_copy(attr, 18, 3, ino_position);
  int size =
      nm_scalar_copy(attr, nm_load(attr[0], 3, 0) && inst_get_ldr_imm_rt(attr[0]) == 7 ? 23 : 18, 3, size_position);
  int nlink = nm_find_nlink(set, 8), corroboration = nm_find_nlink(inc, 16);
  nm_log_info("layout: inode sb=%d ino=%d size=%d nlink=%d/%d\n", sb, ino, size, nlink, corroboration);
  if (sb < 0 || ino < 0 || size < 0 || nlink < 0 || nlink != corroboration || sb > 0x7fff || ino > 0x7fff
      || size > 0x7fff || nlink > 0x7fff)
    return -EINVAL;
  struct_offset.kstat_inode_first = first;
  struct_offset.inode_superblock = sb;
  struct_offset.inode_number = ino;
  struct_offset.inode_size = size;
  struct_offset.inode_nlink = nlink;
  int op = nm_find_dentry_ops(dops);
  nm_log_info("layout: dentry ops=%d\n", op);
  if (op < 0 || op > 0x7fff)
    return -EINVAL;
  struct_offset.dentry_ops = op;
  return 0;
}
