/* SPDX-License-Identifier: GPL-2.0-or-later */
// 已核对完整初始化最多10条，所有写入及RET均匹配；不从最高写入位置猜sizeof。
static int nm_find_mutex_size(const uint32_t* src) {
  if (inst_is_paciasp(src[0])) {
    if (!nm_add_at(src[1], 8, 0, offsetof(struct nm_mutex_owner, wait_next))
        || !nm_store_at(src[2], 3, 31, 0, offsetof(struct nm_mutex_owner, owner))
        || !nm_store_at(src[3], 2, 31, 0, offsetof(struct nm_mutex_owner, wait_lock))
        || !nm_store_at(src[4], 3, 8, 0, offsetof(struct nm_mutex_owner, wait_next)) || !inst_is_stp(src[5])
        || bit(src[5], 26) || inst_get_stp_size(src[5]) != 2 || inst_get_stp_mode(src[5]) != 2
        || inst_get_stp_rt(src[5]) != 8 || inst_get_stp_rt2(src[5]) != 31 || inst_get_stp_rn(src[5]) != 0
        || inst_get_stp_imm(src[5]) != offsetof(struct nm_mutex_owner, wait_prev)
        || !nm_store_at(src[6], 2, 31, 0, offsetof(struct nm_mutex_owner, osq))
        || !nm_store_at(src[7], 3, 31, 0, offsetof(struct nm_mutex_owner_oem, oem[1])) || !inst_is_autiasp(src[8])
        || !inst_is_ret(src[9]) || inst_get_ret_rn(src[9]) != 30)
      return -EOPNOTSUPP;
    return sizeof(struct nm_mutex_owner_oem);
  }
  // GCC将同一完整count型初始化重排；全部字段与RET仍须匹配。
  if (nm_add_at(src[0], 1, 0, offsetof(struct nm_mutex_count, wait_next))) {
    if (!inst_is_movz_imm(src[1]) || inst_get_movz_imm_sf(src[1]) || inst_get_movz_imm_rd(src[1]) != 2
        || inst_get_movz_imm_hw(src[1]) || inst_get_movz_imm_imm16(src[1]) != 1
        || !nm_store_at(src[2], 2, 2, 0, offsetof(struct nm_mutex_count, count))
        || !nm_store_at(src[3], 3, 1, 0, offsetof(struct nm_mutex_count, wait_next))
        || !nm_store_at(src[4], 1, 31, 0, offsetof(struct nm_mutex_count, wait_lock))
        || !nm_store_at(src[5], 1, 31, 0, offsetof(struct nm_mutex_count, wait_lock) + 2)
        || !nm_store_at(src[6], 3, 1, 1, sizeof(void*))
        || !nm_store_at(src[7], 3, 31, 0, offsetof(struct nm_mutex_count, owner))
        || !nm_store_at(src[8], 2, 31, 0, offsetof(struct nm_mutex_count, osq)) || !inst_is_ret(src[9])
        || inst_get_ret_rn(src[9]) != 30)
      return -EOPNOTSUPP;
    return sizeof(struct nm_mutex_count);
  }
  if (inst_is_movz_imm(src[0]) && !inst_get_movz_imm_sf(src[0]) && inst_get_movz_imm_rd(src[0]) == 1
      && !inst_get_movz_imm_hw(src[0]) && inst_get_movz_imm_imm16(src[0]) == 1) {
    if (!nm_store_at(src[1], 2, 1, 0, offsetof(struct nm_mutex_count, count)) || !inst_is_add_imm(src[2])
        || !inst_get_add_imm_sf(src[2]) || inst_get_add_imm_rd(src[2]) != 1 || inst_get_add_imm_rn(src[2]) != 0
        || inst_get_add_imm_imm(src[2]) != offsetof(struct nm_mutex_count, wait_next)
        || !nm_store_at(src[3], 1, 31, 0, offsetof(struct nm_mutex_count, wait_lock))
        || !nm_store_at(src[4], 1, 31, 0, offsetof(struct nm_mutex_count, wait_lock) + 2)
        || !nm_store_at(src[5], 3, 1, 0, offsetof(struct nm_mutex_count, wait_next))
        || !nm_store_at(src[6], 3, 1, 1, sizeof(void*))
        || !nm_store_at(src[7], 3, 31, 0, offsetof(struct nm_mutex_count, owner))
        || !nm_store_at(src[8], 2, 31, 0, offsetof(struct nm_mutex_count, osq)) || !inst_is_ret(src[9])
        || inst_get_ret_rn(src[9]) != 30)
      return -EOPNOTSUPP;
    return sizeof(struct nm_mutex_count);
  }
  if (!inst_is_add_imm(src[0]) || !inst_get_add_imm_sf(src[0]) || inst_get_add_imm_rd(src[0]) != 8
      || inst_get_add_imm_rn(src[0]) != 0 || inst_get_add_imm_imm(src[0]) != offsetof(struct nm_mutex_owner, wait_next)
      || !nm_store_at(src[1], 3, 31, 0, offsetof(struct nm_mutex_owner, owner))
      || !nm_store_at(src[2], 2, 31, 0, offsetof(struct nm_mutex_owner, wait_lock))
      || !nm_store_at(src[3], 3, 8, 0, offsetof(struct nm_mutex_owner, wait_next))
      || !nm_store_at(src[4], 3, 8, 0, offsetof(struct nm_mutex_owner, wait_prev))
      || !nm_store_at(src[5], 2, 31, 0, offsetof(struct nm_mutex_owner, osq)) || !inst_is_ret(src[6])
      || inst_get_ret_rn(src[6]) != 30)
    return -EOPNOTSUPP;
  return sizeof(struct nm_mutex_owner);
}

// user_preparse 首11条在任何分配前核对datalen范围、data非空和连续布局。
static int nm_find_key_preparse_data_legacy(const uint32_t* src) {
  bool saved_prefix = nm_rule_entry_save(src[0]) && nm_rule_entry_save(src[1]) && nm_rule_entry_save(src[2])
                      && nm_rule_entry_save(src[3]);
  int length, input, data_reg;
  // SUB/CMN 实现 0 < datalen < 32768；分支和 NULL data 共用错误出口，窗口止于第10条。
  if (saved_prefix && inst_is_sub_imm(src[5])) {
    if (!nm_load(src[4], 3, 0) || inst_get_ldr_imm_rt(src[4]) != 19 || !inst_get_sub_imm_sf(src[5])
        || inst_get_sub_imm_rd(src[5]) != 8 || inst_get_sub_imm_rn(src[5]) != 19
        || inst_get_sub_imm_imm(src[5]) != 0x8000 || !inst_is_adds_imm(src[6]) || !inst_get_adds_imm_sf(src[6])
        || inst_get_adds_imm_rd(src[6]) != 31 || inst_get_adds_imm_rn(src[6]) != 8
        || inst_get_adds_imm_imm(src[6]) != 0x8000 || !inst_is_b_cond(src[7]) || inst_get_b_cond_cond(src[7]) != 9
        || inst_get_b_cond_label(src[7]) <= 8 || !nm_load(src[8], 3, 0) || inst_get_ldr_imm_rt(src[8]) != 8
        || !inst_is_cbz(src[9]) || !inst_get_cbz_sf(src[9]) || inst_get_cbz_rt(src[9]) != 8
        || inst_get_cbz_label(src[9]) != inst_get_b_cond_label(src[7]) - 8)
      return -EOPNOTSUPP;
    length = inst_get_ldr_imm_imm(src[4]);
    input = inst_get_ldr_imm_imm(src[8]);
    if (input < 0 || input % 8 || input > 4096 - sizeof(struct nm_key_data)
        || length != input + offsetof(struct nm_key_data, datalen))
      return -EINVAL;
    return input;
  }
  if (saved_prefix) {
    if (!nm_load(src[4], 3, 0) || inst_get_ldr_imm_rt(src[4]) != 19 || !inst_is_movn_imm(src[5])
        || !inst_get_movn_imm_sf(src[5]) || inst_get_movn_imm_rd(src[5]) != 8 || inst_get_movn_imm_hw(src[5])
        || inst_get_movn_imm_imm16(src[5]) != 0x7ffe || !inst_is_sub_imm(src[6]) || !inst_get_sub_imm_sf(src[6])
        || inst_get_sub_imm_rd(src[6]) != 9 || inst_get_sub_imm_rn(src[6]) != 19
        || inst_get_sub_imm_imm(src[6]) != 0x8000 || !nm_compare(src[7], 9, 8))
      return -EOPNOTSUPP;
    length = inst_get_ldr_imm_imm(src[4]);
    data_reg = 8;
  } else {
    if (!nm_rule_entry_save(src[0]) || !inst_is_movz_imm(src[1]) || !inst_get_movz_imm_sf(src[1])
        || inst_get_movz_imm_rd(src[1]) != 4 || inst_get_movz_imm_hw(src[1])
        || inst_get_movz_imm_imm16(src[1]) != 0x7ffe || !inst_is_movn_imm(src[2]) || inst_get_movn_imm_sf(src[2])
        || inst_get_movn_imm_rd(src[2]) != 1 || inst_get_movn_imm_hw(src[2]) || inst_get_movn_imm_imm16(src[2]) != 21
        || !nm_rule_entry_save(src[3]) || !nm_rule_entry_save(src[4]) || !nm_load(src[5], 3, 0)
        || inst_get_ldr_imm_rt(src[5]) != 2 || !inst_is_sub_imm(src[6]) || !inst_get_sub_imm_sf(src[6])
        || inst_get_sub_imm_rd(src[6]) != 3 || inst_get_sub_imm_rn(src[6]) != 2 || inst_get_sub_imm_imm(src[6]) != 1
        || !nm_compare(src[7], 3, 4))
      return -EOPNOTSUPP;
    length = inst_get_ldr_imm_imm(src[5]);
    data_reg = 3;
  }
  if (!inst_is_b_cond(src[8]) || inst_get_b_cond_cond(src[8]) != (saved_prefix ? 3 : 8)
      || inst_get_b_cond_label(src[8]) <= 8 || !nm_load(src[9], 3, 0) || inst_get_ldr_imm_rt(src[9]) != data_reg
      || !inst_is_cbz(src[10]) || !inst_get_cbz_sf(src[10]) || inst_get_cbz_rt(src[10]) != data_reg
      || inst_get_cbz_label(src[10]) != inst_get_b_cond_label(src[8]) - 8)
    return -EOPNOTSUPP;
  input = inst_get_ldr_imm_imm(src[9]);
  if (input < 0 || input % 8 || input > 4096 - sizeof(struct nm_key_data)
      || length != input + offsetof(struct nm_key_data, datalen))
    return -EINVAL;
  return input;
}

static int nm_find_key_preparse_data(const uint32_t* src) {
  int old = nm_find_key_preparse_data_legacy(src);
  if (old >= 0 || old == -EINVAL)
    return old;
  if (inst_is_paciasp(src[0]))
    src++;
  unsigned int length_at, limit_at, sub_at, cmp_at, branch_at, data_at, null_at;
  int length_reg, limit_reg, difference, data_reg;
  bool scs = inst_is_str_imm9(src[0]);
  bool gcc = inst_is_movz_imm(src[1]) && inst_get_movz_imm_sf(src[1]);
  if (scs) {
    if (!inst_is_movz_imm(src[5]))
      return -EOPNOTSUPP;
    for (unsigned int i = 0; i < 4; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    length_at = 4;
    limit_at = 5;
    sub_at = 6;
    cmp_at = 7;
    branch_at = 8;
    data_at = 9;
    null_at = 11;
    length_reg = 19;
    limit_reg = 9;
    difference = 8;
    data_reg = 8;
    if (!nm_move(src[10], 20, 0))
      return -EOPNOTSUPP;
  } else if (gcc) {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[2]) || !nm_rule_entry_save(src[3]))
      return -EOPNOTSUPP;
    length_at = 4;
    limit_at = 1;
    sub_at = 5;
    cmp_at = 6;
    branch_at = 7;
    data_at = 8;
    null_at = 9;
    length_reg = 20;
    limit_reg = 1;
    difference = 2;
    data_reg = 1;
  } else {
    for (unsigned int i = 0; i < 3; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    length_at = 3;
    limit_at = 4;
    sub_at = 5;
    cmp_at = 6;
    branch_at = 7;
    data_at = 8;
    null_at = 10;
    length_reg = 19;
    limit_reg = 8;
    difference = 9;
    data_reg = 8;
    if (!nm_move(src[9], 20, 0))
      return -EOPNOTSUPP;
  }
  if (!nm_load(src[length_at], 3, 0) || inst_get_ldr_imm_rt(src[length_at]) != length_reg
      || !inst_is_movz_imm(src[limit_at]) || inst_get_movz_imm_sf(src[limit_at]) != gcc
      || inst_get_movz_imm_rd(src[limit_at]) != limit_reg || inst_get_movz_imm_hw(src[limit_at])
      || inst_get_movz_imm_imm16(src[limit_at]) != 0x7ffe || !inst_is_sub_imm(src[sub_at])
      || !inst_get_sub_imm_sf(src[sub_at]) || inst_get_sub_imm_rd(src[sub_at]) != difference
      || inst_get_sub_imm_rn(src[sub_at]) != length_reg || inst_get_sub_imm_imm(src[sub_at]) != 1
      || !nm_compare(src[cmp_at], difference, limit_reg) || !inst_is_b_cond(src[branch_at])
      || inst_get_b_cond_cond(src[branch_at]) != 8 || inst_get_b_cond_label(src[branch_at]) <= 8
      || !nm_load(src[data_at], 3, 0) || inst_get_ldr_imm_rt(src[data_at]) != data_reg || !inst_is_cbz(src[null_at])
      || !inst_get_cbz_sf(src[null_at]) || inst_get_cbz_rt(src[null_at]) != data_reg
      || inst_get_cbz_label(src[null_at]) != inst_get_b_cond_label(src[branch_at]) - (int)(null_at - branch_at) * 4)
    return -EOPNOTSUPP;
  int input = inst_get_ldr_imm_imm(src[data_at]);
  return input >= 0 && input % 8 == 0 && input <= 4096 - sizeof(struct nm_key_data)
                 && inst_get_ldr_imm_imm(src[length_at]) == input + offsetof(struct nm_key_data, datalen)
             ? input
             : -EINVAL;
}

static int calculate_function_mutex_offsets(void) {
  if (struct_offset.mutex_no_lockdep == 1
      && (struct_offset.mutex_size == sizeof(struct nm_mutex_count)
          || struct_offset.mutex_size == sizeof(struct nm_mutex_owner)
          || struct_offset.mutex_size == sizeof(struct nm_mutex_owner_oem)))
    return 0;
  const uint32_t* mutex = (const void*)kallsyms_lookup_name_by_suffix("__mutex_init");
  if (!mutex)
    return -ENOENT;
  int size = nm_find_mutex_size(mutex);
  if (size < 0)
    return size;
  struct_offset.mutex_size = size;
  struct_offset.mutex_no_lockdep = 1;
  nm_log_info("layout: control mutex=%d/no_dep_map\n", size);
  return 0;
}

static int calculate_function_control_offsets(void) {
  int rc = calculate_function_mutex_offsets();
  if (rc)
    return rc;
  const uint32_t* prep = (const void*)kallsyms_lookup_name_by_suffix("user_preparse");
  if (!prep)
    return -ENOENT;
  int input = nm_find_key_preparse_data(prep);
  if (input < 0)
    return input;
  struct_offset.key_preparse_data = input;
  nm_log_info("layout: control key_input=%d\n", input);
  return 0;
}
