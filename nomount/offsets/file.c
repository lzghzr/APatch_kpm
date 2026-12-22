/* SPDX-License-Identifier: GPL-2.0-or-later */
// CFI只跟随核心代码区内一条直接B，可带一条已确认的BTI C前缀。
static bool nm_code_matches(uintptr_t value, uintptr_t target, uintptr_t start, uintptr_t end) {
  if (!target)
    return false;
  if (value == target)
    return true;
  if (!start || end <= start || end - start < 4 || value < start || value > end - 4 || value % 4)
    return false;
  uint32_t inst = *(const uint32_t*)value;
  if (inst_is_bti_c(inst)) {
    if (end - value < 8)
      return false;
    value += 4;
    inst = *(const uint32_t*)value;
  }
  return inst_is_b(inst) && value + inst_get_b_label(inst) == target;
}

// 仅在已确认的完整原生表范围内找唯一回调；CFI 只跟随核心代码区的一条直接 B。
static int nm_find_file_callback(const uintptr_t* table, int size, uintptr_t target, uintptr_t start, uintptr_t end) {
  if (!table || !target)
    return -ENOENT;
  if (size < sizeof(struct nm_file_io_ops) || size > 4096 || size % 8)
    return -EINVAL;
  int found = -ENOENT;
  for (unsigned int slot = sizeof(struct nm_file_io_ops) / 8; slot < (unsigned int)size / 8; slot++) {
    if (!nm_code_matches(table[slot], target, start, end))
      continue;
    if (found >= 0)
      return -EINVAL;
    found = slot * 8;
  }
  return found;
}

static int calculate_file_callback_offsets(void) {
  const uintptr_t* table = (const void*)kallsyms_lookup_name_by_suffix("def_blk_fops");
  uintptr_t start = kallsyms_lookup_name("_stext"), end = kallsyms_lookup_name("_etext");
  const char* names[] = {"blkdev_open", "blkdev_close", "generic_file_mmap", "generic_file_splice_read"};
  volatile int16_t* slots[] = {&struct_offset.fop_open, &struct_offset.fop_release, &struct_offset.fop_mmap,
                               &struct_offset.fop_splice_read};
  for (unsigned int i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    int offset =
        nm_find_file_callback(table, struct_offset.file_ops_size, kallsyms_lookup_name_by_suffix(names[i]), start, end);
    if (offset < 0)
      return offset;
    *slots[i] = offset;
  }
  nm_log_info("layout: file callbacks open=%d release=%d mmap=%d splice_read=%d\n", struct_offset.fop_open,
              struct_offset.fop_release, struct_offset.fop_mmap, struct_offset.fop_splice_read);
  return 0;
}

static bool nm_argument_changed(uint32_t inst, int reg) {
  if (inst_is_bl(inst) || inst_is_blr(inst) || inst_is_br(inst) || inst_is_ret(inst) || inst_is_b(inst))
    return true;
  if (inst_is_ldp(inst))
    return inst_get_ldp_rt(inst) == reg || inst_get_ldp_rt2(inst) == reg
           || ((inst_get_ldp_mode(inst) == 1 || inst_get_ldp_mode(inst) == 3) && inst_get_ldp_rn(inst) == reg);
  if (inst_is_stp(inst))
    return (inst_get_stp_mode(inst) == 1 || inst_get_stp_mode(inst) == 3) && inst_get_stp_rn(inst) == reg;
  if (inst_is_ldr_imm9(inst) && (inst_get_ldr_imm9_mode(inst) & 1) && inst_get_ldr_imm9_rn(inst) == reg)
    return true;
  if (inst_is_str_imm9(inst))
    return (inst_get_str_imm9_mode(inst) & 1) && inst_get_str_imm9_rn(inst) == reg;
  if (inst_is_str_imm(inst) || inst_is_b_cond(inst) || inst_is_cbz(inst) || inst_is_cbnz(inst) || inst_is_tbz(inst)
      || inst_is_tbnz(inst))
    return false;
  return bits32(inst, 4, 0) == reg;
}

// 整对象构造入口的长度；调用者绑定对象语义及固定窗口，遇未知指令失败。
static int nm_find_complete_object_size(const uint32_t* src, unsigned int count, uintptr_t copy, uintptr_t clear,
                                        uintptr_t table, unsigned int minimum) {
  if (!count || count > 8)
    return -EINVAL;
  if (inst_is_paciasp(src[0]))
    src++;
  int size = -1, input_kind = 0;
  uintptr_t input = 0;
  for (unsigned int i = 0; i < count; i++) {
    uint32_t inst = src[i];
    if (inst_is_bl(inst)) {
      uintptr_t target = (uintptr_t)&src[i] + inst_get_bl_label(inst);
      if ((target != copy || !copy || input_kind != 3 || !table || input != table)
          && (target != clear || !clear || input_kind != 1))
        return -EOPNOTSUPP;
      return size >= (int)minimum && size <= 4096 && !(size % 8) ? size : -EINVAL;
    }
    if (inst_is_movz_imm(inst) && inst_get_movz_imm_rd(inst) == 2 && !inst_get_movz_imm_hw(inst)) {
      size = inst_get_movz_imm_imm16(inst);
    } else if (inst_is_movz_imm(inst) && inst_get_movz_imm_rd(inst) == 1 && !inst_get_movz_imm_hw(inst)
               && !inst_get_movz_imm_imm16(inst)) {
      input_kind = 1;  // memset 的零填充值。
    } else if (inst_is_mov_reg(inst) && !inst_get_mov_reg_sf(inst) && inst_get_mov_reg_rd(inst) == 1
               && inst_get_mov_reg_rm(inst) == 31) {
      input_kind = 1;
    } else if (inst_is_adrp(inst) && inst_get_adrp_rd(inst) == 1) {
      input = ((uintptr_t)&src[i] & ~(uintptr_t)4095) + inst_get_adrp_label(inst);
      input_kind = 2;
    } else if (inst_is_add_imm(inst) && inst_get_add_imm_sf(inst) && inst_get_add_imm_rn(inst) == 1
               && inst_get_add_imm_rd(inst) == 1 && input_kind == 2) {
      input += inst_get_add_imm_imm(inst);
      input_kind = 3;
    } else if (inst_is_add_imm(inst) && inst_get_add_imm_sf(inst) && inst_get_add_imm_rn(inst) == 31
               && inst_get_add_imm_rd(inst) == 29 && !inst_get_add_imm_imm(inst)) {
      // 建立 frame pointer。
    } else if (inst_is_stp(inst) && !bit(inst, 26) && inst_get_stp_size(inst) == 2 && inst_get_stp_rn(inst) == 31
               && inst_get_stp_rt(inst) == 29 && inst_get_stp_rt2(inst) == 30 && inst_get_stp_mode(inst) == 3) {
      // 保存 FP/LR；不改写参数寄存器。
    } else if (nm_store(inst, 3, 31) && inst_get_str_imm_rt(inst) == 19) {
      // 保存 callee-saved x19。
    } else if (inst_is_mov_reg(inst) && inst_get_mov_reg_sf(inst) && inst_get_mov_reg_rd(inst) == 19
               && !inst_get_mov_reg_rm(inst)) {
      // 把入口参数保存在 x19。
    } else if (inst_is_str_imm9(inst) && !bit(inst, 26) && inst_get_str_imm9_size(inst) == 3
               && inst_get_str_imm9_rn(inst) == 18 && inst_get_str_imm9_rt(inst) == 30
               && inst_get_str_imm9_mode(inst) == 1 && inst_get_str_imm9_imm9(inst) == 8) {
      // 目标 SCS 序言。
    } else {
      // 只接受已核对的序言和参数设置；未知指令可能有隐式目的寄存器。
      return -EOPNOTSUPP;
    }
  }
  return -ENOENT;
}

// tty_default_fops 的首个 BL 仍限定在前7条。
static int nm_find_file_operations_size(const uint32_t* src, uintptr_t copy, uintptr_t clear, uintptr_t table) {
  return nm_find_complete_object_size(src, 7, copy, clear, table, sizeof(struct nm_file_io_ops));
}

static int nm_find_private_fields(const uint32_t* src, struct struct_offset* next) {
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i + 2 < 4; i++) {
    if (nm_load(src[i], 3, 0) && inst_get_ldr_imm_rt(src[i]) != 1 && inst_is_cbz(src[i + 1])
        && inst_get_cbz_sf(src[i + 1]) && inst_get_cbz_imm19(src[i + 1]) == 2
        && inst_get_cbz_rt(src[i + 1]) == inst_get_ldr_imm_rt(src[i]) && nm_store(src[i + 2], 3, 1)
        && inst_get_str_imm_rt(src[i + 2]) == inst_get_ldr_imm_rt(src[i])) {
      int inode = inst_get_ldr_imm_imm(src[i]), file = inst_get_str_imm_imm(src[i + 2]);
      if (inode > 0x7fff || file > 0x7fff)
        return -EINVAL;
      next->inode_private = inode;
      next->file_private = file;
      return 0;
    }
    if (nm_argument_changed(src[i], 0) || nm_argument_changed(src[i], 1))
      break;
  }
  return -ENOENT;
}

static int nm_find_file_cred(const uint32_t* src) {
  // BTI入口：cap检查及全局审计开关分支之前，x0始终为原始file。
  if (inst_is_bti_c(src[0])) {
    if (!inst_is_subs_imm(src[1]) || inst_get_subs_imm_sf(src[1]) || inst_get_subs_imm_rd(src[1]) != 31
        || inst_get_subs_imm_rn(src[1]) != 2 || inst_get_subs_imm_imm(src[1]) != 41 || !inst_is_b_cond(src[2])
        || inst_get_b_cond_cond(src[2]) != 2 || inst_get_b_cond_label(src[2]) <= 44 || !inst_is_paciasp(src[3]))
      return -EOPNOTSUPP;
    for (unsigned int i = 4; i <= 9; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!inst_is_adrp(src[10]) || inst_get_adrp_rd(src[10]) != 8 || !nm_load(src[11], 3, 8)
        || inst_get_ldr_imm_rt(src[11]) != 22 || !inst_is_cbz(src[12]) || !inst_get_cbz_sf(src[12])
        || inst_get_cbz_rt(src[12]) != 22 || inst_get_cbz_label(src[12]) <= 4 || !nm_load(src[13], 3, 0)
        || inst_get_ldr_imm_rt(src[13]) != 21)
      return -EOPNOTSUPP;
    return inst_get_ldr_imm_imm(src[13]);
  }
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i < 8; i++) {
    if (nm_load(src[i], 3, 0) && inst_get_ldr_imm_rt(src[i]) == 0)
      return inst_get_ldr_imm_imm(src[i]);
    if (nm_argument_changed(src[i], 0))
      break;
  }
  // file_ns_capable 的入口 CMP W2,B.LS 跳过无效 capability 的告警块；x0 沿该边保持为 file。
  if (inst_is_stp(src[0]) && !bit(src[0], 26) && inst_get_stp_rn(src[0]) == 31 && inst_get_stp_rt(src[0]) == 29
      && inst_get_stp_rt2(src[0]) == 30 && inst_get_stp_mode(src[0]) == 3 && inst_is_subs_imm(src[1])
      && !inst_get_subs_imm_sf(src[1]) && inst_get_subs_imm_rn(src[1]) == 2 && inst_get_subs_imm_rd(src[1]) == 31
      && !inst_get_subs_imm_sh(src[1]) && inst_get_subs_imm_imm12(src[1]) > 0 && inst_get_subs_imm_imm12(src[1]) < 64
      && inst_is_add_imm(src[2]) && inst_get_add_imm_sf(src[2]) && inst_get_add_imm_rn(src[2]) == 31
      && inst_get_add_imm_rd(src[2]) == 29 && !inst_get_add_imm_imm(src[2]) && inst_is_b_cond(src[3])
      && inst_get_b_cond_cond(src[3]) == 9) {
    int delta = inst_get_b_cond_imm19(src[3]);
    if (delta > 0 && delta < 9 && nm_load(src[3 + delta], 3, 0) && !inst_get_ldr_imm_rt(src[3 + delta]))
      return inst_get_ldr_imm_imm(src[3 + delta]);
  }
  return -ENOENT;
}

static int nm_find_file_flags(const uint32_t* src) {
  if (inst_is_paciasp(src[0]))
    src++;
  for (unsigned int i = 0; i + 2 < 5; i++) {
    unsigned int mask = i + 1;
    bool zero_result =
        (inst_is_mov_reg(src[mask]) && !inst_get_mov_reg_sf(src[mask]) && !inst_get_mov_reg_rd(src[mask])
         && inst_get_mov_reg_rm(src[mask]) == 31)
        || (inst_is_movz_imm(src[mask]) && !inst_get_movz_imm_sf(src[mask]) && !inst_get_movz_imm_rd(src[mask])
            && !inst_get_movz_imm_hw(src[mask]) && !inst_get_movz_imm_imm16(src[mask]));
    if (zero_result && mask + 2 < 5 && inst_get_ldr_imm_rt(src[i]) != 0)
      mask++;
    if (nm_load(src[i], 2, 1) && inst_get_ldr_imm_rt(src[i]) != 1 && mask + 1 < 5 && inst_is_and_imm(src[mask])
        && !inst_get_and_imm_sf(src[mask]) && inst_get_and_imm_rn(src[mask]) == inst_get_ldr_imm_rt(src[i])
        && inst_get_and_imm_rd(src[mask]) == inst_get_ldr_imm_rt(src[i]) && nm_store(src[mask + 1], 2, 1)
        && inst_get_str_imm_rt(src[mask + 1]) == inst_get_ldr_imm_rt(src[i])
        && inst_get_str_imm_imm(src[mask + 1]) == inst_get_ldr_imm_imm(src[i])) {
      int mode = inst_get_ldr_imm_imm(src[i]);
      return mode >= offsetof(struct nm_file_flags_mode, f_mode) ? mode - offsetof(struct nm_file_flags_mode, f_mode)
                                                                 : -EINVAL;
    }
    if (inst_is_b_cond(src[i]) || inst_is_cbz(src[i]) || inst_is_cbnz(src[i]) || inst_is_tbz(src[i])
        || inst_is_tbnz(src[i]) || nm_argument_changed(src[i], 1))
      break;
  }
  return -ENOENT;
}

static int calculate_file_entry_offsets(void) {
  const uint32_t* open = (const void*)kallsyms_lookup_name("simple_open");
  const uint32_t* seek = (const void*)kallsyms_lookup_name("noop_llseek");
  const uint32_t* flags = (const void*)kallsyms_lookup_name("nonseekable_open");
  const uint32_t* cred = (const void*)kallsyms_lookup_name("file_ns_capable");
  if (!open || !seek || !flags || !cred)
    return -ENOENT;
  struct struct_offset next = struct_offset;
  int rc = nm_find_private_fields(open, &next);
  if (rc)
    return rc;
  if (inst_is_paciasp(seek[0]))
    seek++;
  int ret_at = inst_is_autiasp(seek[1]) ? 2 : 1;
  int position = nm_load(seek[0], 3, 0) && inst_get_ldr_imm_rt(seek[0]) == 0 && inst_is_ret(seek[ret_at])
                     ? inst_get_ldr_imm_imm(seek[0])
                     : -ENOENT;
  int mode = nm_find_file_flags(flags), credentials = nm_find_file_cred(cred);
  if (position < 0 || mode < 0 || credentials < 0 || position > 0x7fff || mode > 0x7fff || credentials > 0x7fff)
    return -EINVAL;
  next.file_position = position;
  next.file_flags = mode;
  next.file_cred = credentials;
  const uint32_t* defaults = (const void*)kallsyms_lookup_name_by_suffix("tty_default_fops");
  if (!defaults)
    return -ENOENT;
  int size = nm_find_file_operations_size(defaults, kallsyms_lookup_name("memcpy"), kallsyms_lookup_name("memset"),
                                          kallsyms_lookup_name_by_suffix("tty_fops"));
  if (size < 0)
    return size;
  next.file_ops_size = size;
  nm_log_info("layout: file_operations size=%d (tty_default_fops)\n", size);
  // 对象字段与完整表尺寸已有入口证据；其余回调位置另行取得。
  struct_offset = next;
  return 0;
}
