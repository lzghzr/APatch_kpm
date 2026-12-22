/* SPDX-License-Identifier: GPL-2.0-or-later */
static bool nm_page_address(const uint32_t* src, int rd) {
  return inst_is_adrp(src[0]) && inst_get_adrp_rd(src[0]) == rd && inst_is_add_imm(src[1])
         && inst_get_add_imm_sf(src[1]) && inst_get_add_imm_rd(src[1]) == rd && inst_get_add_imm_rn(src[1]) == rd
         && !inst_get_add_imm_sh(src[1]);
}

static bool nm_load_unscaled(uint32_t inst, int rt, int rn, int offset, int mode) {
  return inst_is_ldr_imm9(inst) && !bit(inst, 26) && inst_get_ldr_imm9_opc(inst) == 1
         && inst_get_ldr_imm9_size(inst) == 3 && inst_get_ldr_imm9_rt(inst) == rt && inst_get_ldr_imm9_rn(inst) == rn
         && inst_get_ldr_imm9_imm9(inst) == offset && inst_get_ldr_imm9_mode(inst) == mode;
}

// register_key_type前18／19条：原始type保存在callee-saved寄存器，name@0传给strcmp。
static int nm_check_key_name_legacy(const uint32_t* src, uintptr_t compare) {
  // 另一种GCC保存寄存器分配；原始type与链表容器分别保留到strcmp实参。
  if (nm_move(src[7], 21, 0)) {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[1]) || !nm_rule_entry_save(src[2])
        || !inst_is_adrp(src[3]) || inst_get_adrp_rd(src[3]) != 24 || !nm_rule_entry_save(src[4])
        || !inst_is_add_imm(src[5]) || !inst_get_add_imm_sf(src[5]) || inst_get_add_imm_rd(src[5]) != 19
        || inst_get_add_imm_rn(src[5]) != 24 || inst_get_add_imm_sh(src[5]) || !nm_rule_entry_save(src[6])
        || !nm_add_at(src[8], 0, 19, 48) || !nm_add_at(src[9], 23, 19, 96) || !inst_is_bl(src[10])
        || !nm_load_at(src[11], 22, 19, 96) || !inst_is_sub_imm(src[12]) || !inst_get_sub_imm_sf(src[12])
        || inst_get_sub_imm_rd(src[12]) != 20 || inst_get_sub_imm_rn(src[12]) != 22 || inst_get_sub_imm_sh(src[12])
        || inst_get_sub_imm_imm(src[12]) != 112 || !nm_add_at(src[13], 0, 20, 112) || !nm_compare(src[14], 0, 23)
        || !inst_is_b_cond(src[15]) || inst_get_b_cond_cond(src[15]) || inst_get_b_cond_label(src[15]) <= 12
        || !nm_load_at(src[16], 0, 20, offsetof(struct nm_key_type_head, name))
        || !nm_load_at(src[17], 1, 21, offsetof(struct nm_key_type_head, name)) || !inst_is_bl(src[18])
        || (uintptr_t)&src[18] + inst_get_bl_label(src[18]) != compare)
      return -EOPNOTSUPP;
    return 0;
  }
  bool scs = inst_is_str_imm9(src[0]);
  if (scs) {
    for (unsigned int i = 0; i < 5; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_move(src[5], 19, 0) || !nm_page_address(&src[6], 0) || !inst_is_bl(src[8]) || !nm_page_address(&src[9], 20)
        || !nm_move(src[11], 21, 20) || !nm_load_at(src[12], 21, 21, 0) || !nm_compare(src[13], 21, 20)
        || !nm_load_unscaled(src[15], 0, 21, -120, 0)
        || !nm_load_at(src[16], 1, 19, offsetof(struct nm_key_type_head, name)))
      return -EOPNOTSUPP;
  } else {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[1]) || !nm_rule_entry_save(src[2])
        || !inst_is_adrp(src[3]) || inst_get_adrp_rd(src[3]) != 20 || !nm_rule_entry_save(src[4])
        || !inst_is_add_imm(src[5]) || !inst_get_add_imm_sf(src[5]) || inst_get_add_imm_rd(src[5]) != 19
        || inst_get_add_imm_rn(src[5]) != 20 || inst_get_add_imm_sh(src[5]) || !nm_rule_entry_save(src[6])
        || !nm_move(src[7], 22, 0) || !nm_add_at(src[8], 0, 19, 48) || !inst_is_bl(src[9])
        || !nm_load_unscaled(src[10], 23, 19, 88, 3) || !inst_is_sub_imm(src[11]) || !inst_get_sub_imm_sf(src[11])
        || inst_get_sub_imm_rd(src[11]) != 21 || inst_get_sub_imm_rn(src[11]) != 23
        || inst_get_sub_imm_imm(src[11]) != 112 || !nm_add_at(src[12], 0, 21, 112) || !nm_compare(src[13], 19, 0)
        || !nm_load_at(src[15], 0, 21, offsetof(struct nm_key_type_head, name))
        || !nm_load_at(src[16], 1, 22, offsetof(struct nm_key_type_head, name)))
      return -EOPNOTSUPP;
  }
  if (!inst_is_b_cond(src[14]) || inst_get_b_cond_cond(src[14]) || inst_get_b_cond_label(src[14]) <= 12
      || !inst_is_bl(src[17]) || (uintptr_t)&src[17] + inst_get_bl_label(src[17]) != compare)
    return -EOPNOTSUPP;
  return 0;
}

// 返回注册遍历中的link起点，并标出首次锁调用、可见的class清零调用及其对象内起点。
// 旧入口仍执行原判据；新入口分别限23/21条，不把未知指令当作无关prologue。
static int nm_find_key_registration(const uint32_t* src, uintptr_t compare, int* lock_call, int* class_call,
                                    int* class_offset) {
  *class_call = *class_offset = -1;
  if (!nm_check_key_name_legacy(src, compare)) {
    if (nm_move(src[7], 21, 0)) {
      *lock_call = 10;
      return inst_get_sub_imm_imm(src[12]);
    }
    if (inst_is_str_imm9(src[0])) {
      *lock_call = 8;
      return -inst_get_ldr_imm9_imm9(src[15]);
    }
    *lock_call = 9;
    return inst_get_sub_imm_imm(src[11]);
  }
  // GCC：原始type在x24，name暂存在x21；链表容器x19的两次换算必须一致。
  if (inst_is_adrp(src[3]) && inst_get_adrp_rd(src[3]) == 22 && nm_move(src[7], 24, 0)) {
    if (!nm_rule_entry_save(src[0]) || !nm_rule_entry_save(src[1]) || !nm_rule_entry_save(src[2])
        || !nm_rule_entry_save(src[4]) || !nm_rule_entry_save(src[6]) || !inst_is_add_imm(src[5])
        || !inst_get_add_imm_sf(src[5]) || inst_get_add_imm_rd(src[5]) != 20 || inst_get_add_imm_rn(src[5]) != 22
        || inst_get_add_imm_sh(src[5]) || !nm_add_at(src[8], 0, 20, 48) || !inst_is_bl(src[9])
        || !nm_load_unscaled(src[10], 23, 20, 96, 3) || !nm_compare(src[11], 23, 20) || !inst_is_sub_imm(src[12])
        || !inst_get_sub_imm_sf(src[12]) || inst_get_sub_imm_rd(src[12]) != 19 || inst_get_sub_imm_rn(src[12]) != 23
        || inst_get_sub_imm_sh(src[12]) || !inst_is_b_cond(src[13]) || inst_get_b_cond_cond(src[13])
        || inst_get_b_cond_label(src[13]) <= 12 || !nm_load_at(src[14], 21, 24, 0) || !inst_is_b(src[15])
        || inst_get_b_label(src[15]) != 20)
      return -EOPNOTSUPP;
    int link = inst_get_sub_imm_imm(src[12]);
    if (!nm_load_at(src[16], 19, 19, link) || !nm_compare(src[17], 19, 20) || !inst_is_sub_imm(src[18])
        || !inst_get_sub_imm_sf(src[18]) || inst_get_sub_imm_rd(src[18]) != 19 || inst_get_sub_imm_rn(src[18]) != 19
        || inst_get_sub_imm_sh(src[18]) || inst_get_sub_imm_imm(src[18]) != link || !inst_is_b_cond(src[19])
        || inst_get_b_cond_cond(src[19]) || inst_get_b_cond_label(src[19]) <= 12 || !nm_load_at(src[20], 0, 19, 0)
        || !nm_move(src[21], 1, 21) || !inst_is_bl(src[22])
        || (uintptr_t)&src[22] + inst_get_bl_label(src[22]) != compare)
      return -EOPNOTSUPP;
    *lock_call = 9;
    return link;
  }
  unsigned int name, branch, head;
  if (inst_is_paciasp(src[0])) {
    for (unsigned int i = 1; i <= 6; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_move(src[7], 20, 0) || !nm_page_address(&src[8], 0) || !inst_is_bl(src[10])
        || !nm_page_address(&src[11], 22) || !nm_load_at(src[13], 19, 22, 0) || !nm_compare(src[14], 19, 22)
        || !nm_load_at(src[16], 21, 20, 0) || !nm_move(src[17], 23, 19) || !nm_move(src[19], 1, 21))
      return -EOPNOTSUPP;
    *lock_call = 10;
    name = 18;
    branch = 15;
    head = 23;
  } else {
    bool wide = nm_move(src[5], 19, 0) && nm_add_at(src[2], 29, 31, 0);
    unsigned int saved = wide ? 5 : (inst_is_str_imm9(src[0]) ? 5 : 4);
    // 只有class目标地址构造可触发长窗口，旧入口的截短保护页不向后扩读。
    if (!nm_move(src[saved], 19, 0) || !inst_is_add_imm(src[saved + 1]) || !inst_get_add_imm_sf(src[saved + 1])
        || inst_get_add_imm_rd(src[saved + 1]) || inst_get_add_imm_rn(src[saved + 1])
        || inst_get_add_imm_sh(src[saved + 1]))
      return -EOPNOTSUPP;
    for (unsigned int i = 0; i < saved; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_move32(src[saved + 2], 1, 31) || !nm_zero64(src[saved + 3], 2) || !inst_is_bl(src[saved + 4])
        || !nm_page_address(&src[saved + 5], 0) || !inst_is_bl(src[saved + 7]))
      return -EOPNOTSUPP;
    // 长入口的表头、游标、type->name 成组分配：(x22,x20,x21) 或 (x21,x22,x20)。
    bool list21 = wide && inst_is_adrp(src[13]) && inst_get_adrp_rd(src[13]) == 21;
    int list = wide && !list21 ? 22 : 21;
    int cursor = list21 ? 22 : 20;
    if (!nm_page_address(&src[saved + 8], list) || !nm_load_at(src[saved + 10], cursor, list, 0)
        || !nm_compare(src[saved + 11], cursor, list))
      return -EOPNOTSUPP;
    *class_offset = inst_get_add_imm_imm(src[saved + 1]);
    *class_call = saved + 4;
    *lock_call = saved + 7;
    branch = saved + 12;
    if (wide) {
      int type_name = list21 ? 20 : 21;
      if (list21) {
        if (!nm_frame_save_19_23(src) || inst_get_b_cond_label(src[17]) != 40)
          return -EOPNOTSUPP;
        // 注销入口可能没有独立的尾部见证；注册侧先核对清零边界和两个调用目标。
        uintptr_t clear = kallsyms_lookup_name_by_suffix("memset");
        uintptr_t lock = kallsyms_lookup_name_by_suffix("down_write");
        if (!clear || !lock)
          return -ENOENT;
        if ((uintptr_t)&src[9] + inst_get_bl_label(src[9]) != clear
            || (uintptr_t)&src[12] + inst_get_bl_label(src[12]) != lock
            || *class_offset != -inst_get_ldr_imm9_imm9(src[20]) + (int)sizeof(struct nm_key_type_tail))
          return -EINVAL;
      }
      if (!nm_load_at(src[18], type_name, 19, 0) || !nm_move(src[19], 23, cursor) || !nm_move(src[21], 1, type_name))
        return -EOPNOTSUPP;
      name = 20;
      head = 23;
    } else {
      name = saved + 13;
      head = 20;
      if (!nm_load_at(src[name + 1], 1, 19, 0))
        return -EOPNOTSUPP;
    }
  }
  if (!inst_is_b_cond(src[branch]) || inst_get_b_cond_cond(src[branch]) || inst_get_b_cond_label(src[branch]) <= 12
      || !inst_is_ldr_imm9(src[name]) || !nm_load_unscaled(src[name], 0, head, inst_get_ldr_imm9_imm9(src[name]), 0)
      || !inst_is_bl(src[name + 2]) || (uintptr_t)&src[name + 2] + inst_get_bl_label(src[name + 2]) != compare)
    return -EOPNOTSUPP;
  int link = -inst_get_ldr_imm9_imm9(src[name]);
  return link >= NM_KEY_TYPE_PROBE_SIZE && link % 8 == 0 ? link : -EINVAL;
}

static int nm_check_key_name(const uint32_t* src, uintptr_t compare) {
  int lock_call, class_call, class_offset;
  int link = nm_find_key_registration(src, compare, &lock_call, &class_call, &class_offset);
#ifndef CONFIG_KPM_BASELINES
  // 即使完整尾部尚未覆盖，已识别的注册链表写入也必须落在自建容量内。
  if (link >= 0 && link > NM_OWNED_OPERATIONS_CAPACITY - sizeof(struct nm_key_type_tail))
    return -E2BIG;
#endif
  return link < 0 ? link : 0;
}

static bool nm_max_signed64(uint32_t inst, int rd) {
  return inst_is_movn_imm(inst) && inst_get_movn_imm_sf(inst) && inst_get_movn_imm_rd(inst) == rd
         && inst_get_movn_imm_hw(inst) == 3 && inst_get_movn_imm_imm16(inst) == 0x8000;
}

// key_instantiate_and_link前22／26条：从key->type核对def_datalen及preparse读取。
static int nm_find_key_callback_slot_legacy(const uint32_t* src) {
  int slot;
  if (inst_is_str_imm9(src[0])) {
    bool reordered = nm_move(src[10], 20, 4);
    if (!nm_rule_entry_save(src[0]) || !inst_is_sub_imm(src[1]) || !inst_get_sub_imm_sf(src[1])
        || inst_get_sub_imm_rd(src[1]) != 31 || inst_get_sub_imm_rn(src[1]) != 31 || inst_get_sub_imm_imm(src[1]) != 160
        || !nm_rule_entry_save(src[2]) || !nm_rule_entry_save(src[3]) || !nm_rule_entry_save(src[4])
        || !nm_add_at(src[5], 29, 31, 112) || !inst_is_adrp(src[6]) || inst_get_adrp_rd(src[6]) != 8
        || !nm_move(src[7], 19, 0) || !nm_max_signed64(src[8], 10) || !nm_load(src[9], 3, 8)
        || inst_get_ldr_imm_rt(src[9]) != 8
        || !(reordered ? (nm_move(src[11], 21, 0) && nm_move(src[12], 22, 3))
                       : (nm_move(src[10], 21, 4) && nm_move(src[11], 20, 3) && nm_move(src[12], 22, 0)))
        || !inst_is_str_imm9(src[13]) || bit(src[13], 26) || inst_get_str_imm9_size(src[13]) != 3
        || inst_get_str_imm9_rt(src[13]) != 8 || inst_get_str_imm9_rn(src[13]) != 29 || inst_get_str_imm9_mode(src[13])
        || inst_get_str_imm9_imm9(src[13]) != -8 || !inst_is_ldr_imm9(src[14])
        || !nm_load_unscaled(src[14], 8, 19, inst_get_ldr_imm9_imm9(src[14]), 3) || inst_get_ldr_imm9_imm9(src[14]) <= 0
        || inst_get_ldr_imm9_imm9(src[14]) % 8 || !nm_pair_store_at(src[reordered ? 16 : 15], 31, 31, 31, 40)
        || !nm_pair_store_at(src[reordered ? 17 : 16], 31, 31, 31, 56)
        || !nm_pair_store_at(src[reordered ? 18 : 17], 1, 2, 31, 72)
        || !nm_load_at(src[reordered ? 19 : 18], 9, 8, offsetof(struct nm_key_type_head, def_datalen))
        || !nm_pair_store_at(src[reordered ? 15 : 19], 31, 31, 31, 24) || !nm_pair_store_at(src[20], 9, 10, 31, 88)
        || !nm_load(src[21], 3, 8) || inst_get_ldr_imm_rt(src[21]) != 8)
      return -EOPNOTSUPP;
    slot = inst_get_ldr_imm_imm(src[21]);
  } else {
    if (!nm_rule_entry_save(src[0]) || !inst_is_adrp(src[1]) || inst_get_adrp_rd(src[1]) != 5
        || !nm_rule_entry_save(src[2]) || !nm_rule_entry_save(src[3]) || !nm_rule_entry_save(src[4])
        || !nm_move(src[5], 21, 0) || !nm_add_at(src[6], 19, 29, 72) || !nm_load(src[7], 3, 5)
        || inst_get_ldr_imm_rt(src[7]) != 0 || !nm_move(src[8], 22, 3) || !nm_store_at(src[9], 3, 0, 29, 152))
      return -EOPNOTSUPP;
    for (unsigned int i = 10; i <= 13; i++)
      if (!nm_pair_store_at(src[i], 31, 31, 19, (i - 10) * 16))
        return -EOPNOTSUPP;
    if (!nm_load(src[14], 3, 21) || inst_get_ldr_imm_rt(src[14]) != 0 || !inst_get_ldr_imm_imm(src[14])
        || !nm_rule_entry_save(src[15]) || !nm_pair_store_at(src[16], 31, 31, 19, 64)
        || !nm_store_at(src[17], 3, 1, 29, 112) || !nm_move(src[18], 24, 4) || !nm_store_at(src[19], 3, 2, 29, 120)
        || !nm_move(src[20], 23, 5) || !nm_load_at(src[21], 1, 0, offsetof(struct nm_key_type_head, def_datalen))
        || !nm_store_at(src[22], 3, 1, 29, 128) || !nm_max_signed64(src[23], 1) || !nm_store_at(src[24], 3, 1, 29, 136)
        || !nm_load(src[25], 3, 0) || inst_get_ldr_imm_rt(src[25]) != 20)
      return -EOPNOTSUPP;
    slot = inst_get_ldr_imm_imm(src[25]);
  }
  if (slot < sizeof(struct nm_key_type_head) || slot + sizeof(struct nm_key_callbacks) > NM_KEY_TYPE_PROBE_SIZE)
    return -EINVAL;
  return slot;
}

// 新入口从key实参一直核对到type->def_datalen与preparse；最多30条，旧窗口不扩大。
static int nm_find_key_callback_slot(const uint32_t* src) {
  int slot = nm_find_key_callback_slot_legacy(src);
  if (slot >= 0 || slot == -EINVAL)
    return slot;
  bool pac = inst_is_paciasp(src[0]);
  bool sub = inst_is_sub_imm(src[pac ? 1 : 0]);
  if (!sub) {
    // GCC count型目标：key保存在x20，type读入x0，前24条内没有调用。
    if (!nm_rule_entry_save(src[0]) || !nm_add_at(src[1], 29, 31, 0))
      return -EOPNOTSUPP;
    for (unsigned int i = 2; i <= 4; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_pair_store_at(src[5], 31, 31, 29, 128) || !nm_pair_store_at(src[6], 31, 31, 29, 112)
        || !nm_move(src[7], 20, 0) || !nm_load(src[8], 3, 0) || inst_get_ldr_imm_rt(src[8]) != 0
        || !inst_get_ldr_imm_imm(src[8]) || inst_get_ldr_imm_imm(src[8]) % 8 || !nm_store_at(src[9], 3, 31, 29, 144)
        || !inst_is_adrp(src[10]) || inst_get_adrp_rd(src[10]) != 22 || !nm_store_at(src[11], 3, 1, 29, 120)
        || !nm_move(src[12], 21, 3) || !nm_pair_store_at(src[13], 31, 31, 29, 80)
        || !nm_pair_store_at(src[14], 31, 31, 29, 96) || !nm_store_at(src[15], 3, 2, 29, 128)
        || !nm_move(src[16], 23, 4) || !nm_load(src[17], 3, 22) || inst_get_ldr_imm_rt(src[17]) != 1
        || !nm_load_at(src[18], 2, 0, 8) || !nm_store_at(src[19], 3, 2, 29, 136) || !nm_max_signed64(src[20], 2)
        || !nm_store_at(src[21], 3, 2, 29, 144) || !nm_store_at(src[22], 3, 1, 29, 152) || !nm_load(src[23], 3, 0)
        || inst_get_ldr_imm_rt(src[23]) != 1)
      return -EOPNOTSUPP;
    slot = inst_get_ldr_imm_imm(src[23]);
  } else {
    unsigned int frame = pac ? 1 : 0;
    if (!inst_get_sub_imm_sf(src[frame]) || inst_get_sub_imm_rd(src[frame]) != 31
        || inst_get_sub_imm_rn(src[frame]) != 31 || inst_get_sub_imm_imm(src[frame]) != 160)
      return -EOPNOTSUPP;
    if (pac) {
      for (unsigned int i = 2; i <= 6; i++)
        if (!nm_rule_entry_save(src[i]))
          return -EOPNOTSUPP;
      if (!nm_add_at(src[7], 29, 31, 96) || !inst_is_adrp(src[8]) || inst_get_adrp_rd(src[8]) != 8
          || !nm_load(src[9], 3, 8) || inst_get_ldr_imm_rt(src[9]) != 8 || !nm_max_signed64(src[10], 10)
          || !nm_move(src[11], 20, 4) || !nm_move(src[12], 19, 0) || !nm_pair_store_at(src[14], 31, 31, 31, 8)
          || !nm_pair_store_at(src[15], 31, 31, 31, 24) || !nm_pair_store_at(src[16], 31, 31, 31, 40)
          || !nm_pair_store_at(src[17], 31, 31, 31, 72) || !nm_pair_store_at(src[18], 1, 2, 31, 56)
          || !nm_load(src[19], 3, 0) || inst_get_ldr_imm_rt(src[19]) != 8 || !inst_get_ldr_imm_imm(src[19])
          || inst_get_ldr_imm_imm(src[19]) % 8 || !nm_move(src[20], 21, 3) || !nm_load_at(src[21], 9, 8, 8)
          || !nm_pair_store_at(src[22], 9, 10, 31, 72) || !nm_load(src[23], 3, 8) || inst_get_ldr_imm_rt(src[23]) != 22)
        return -EOPNOTSUPP;
      uint32_t save = src[13];
      if (!inst_is_str_imm9(save) || bit(save, 26) || inst_get_str_imm9_size(save) != 3
          || inst_get_str_imm9_rt(save) != 8 || inst_get_str_imm9_rn(save) != 29 || inst_get_str_imm9_mode(save)
          || inst_get_str_imm9_imm9(save) != -8)
        return -EOPNOTSUPP;
      slot = inst_get_ldr_imm_imm(src[23]);
    } else {
      bool scs = inst_is_str_imm9(src[1]);
      unsigned int fp = scs ? 6 : 2, page = scs ? 7 : 6;
      for (unsigned int i = 1; i < page; i++)
        if (i != fp && !nm_rule_entry_save(src[i]))
          return -EOPNOTSUPP;
      if (!nm_add_at(src[fp], 29, 31, 96) || !inst_is_adrp(src[page]) || inst_get_adrp_rd(src[page]) != 8)
        return -EOPNOTSUPP;
      unsigned int save, call, type, callback;
      if (scs) {
        if (!nm_load(src[8], 3, 8) || inst_get_ldr_imm_rt(src[8]) != 8 || !nm_move(src[9], 22, 2)
            || !nm_move(src[10], 23, 1) || !nm_move(src[11], 19, 0) || !nm_add_at(src[12], 0, 31, 16)
            || !inst_is_movz_imm(src[13]) || inst_get_movz_imm_sf(src[13]) || inst_get_movz_imm_rd(src[13]) != 2
            || inst_get_movz_imm_hw(src[13]) || inst_get_movz_imm_imm16(src[13]) != 72 || !nm_move32(src[14], 1, 31)
            || !nm_move(src[15], 21, 4) || !nm_move(src[16], 20, 3))
          return -EOPNOTSUPP;
        for (unsigned int i = 18; i <= 22; i++)
          if (!nm_pair_store_at(src[i], 31, 31, 31, 72 - (i - 18) * 16))
            return -EOPNOTSUPP;
        if (!nm_pair_store_at(src[24], 23, 22, 31, 56) || !nm_load(src[25], 3, 19) || inst_get_ldr_imm_rt(src[25]) != 8
            || !inst_get_ldr_imm_imm(src[25]) || inst_get_ldr_imm_imm(src[25]) % 8 || !nm_max_signed64(src[26], 10))
          return -EOPNOTSUPP;
        save = 17;
        call = 23;
        type = 25;
        callback = 29;
      } else {
        if (!nm_move(src[7], 23, 2) || !nm_move(src[8], 24, 1) || !nm_move(src[9], 22, 0) || !inst_is_movz_imm(src[10])
            || inst_get_movz_imm_sf(src[10]) || inst_get_movz_imm_rd(src[10]) != 2 || inst_get_movz_imm_hw(src[10])
            || inst_get_movz_imm_imm16(src[10]) != 72 || !nm_add_at(src[11], 0, 31, 16) || !nm_load(src[12], 3, 8)
            || inst_get_ldr_imm_rt(src[12]) != 8 || !nm_move32(src[13], 1, 31) || !nm_move(src[14], 21, 4)
            || !nm_move(src[15], 20, 3) || !nm_move(src[18], 19, 22) || !nm_pair_store_at(src[19], 24, 23, 31, 56)
            || !nm_max_signed64(src[20], 10) || !inst_is_ldr_imm9(src[21])
            || !nm_load_unscaled(src[21], 8, 19, inst_get_ldr_imm9_imm9(src[21]), 3)
            || inst_get_ldr_imm9_imm9(src[21]) <= 0 || inst_get_ldr_imm9_imm9(src[21]) % 8)
          return -EOPNOTSUPP;
        save = 16;
        call = 17;
        type = 21;
        callback = 24;
      }
      uint32_t canary = src[save];
      uintptr_t clear = kallsyms_lookup_name_by_suffix("memset");
      if (!inst_is_str_imm9(canary) || bit(canary, 26) || inst_get_str_imm9_size(canary) != 3
          || inst_get_str_imm9_rt(canary) != 8 || inst_get_str_imm9_rn(canary) != 29 || inst_get_str_imm9_mode(canary)
          || inst_get_str_imm9_imm9(canary) != -8 || !clear || !inst_is_bl(src[call])
          || (uintptr_t)&src[call] + inst_get_bl_label(src[call]) != clear)
        return -EOPNOTSUPP;
      if (scs && !nm_load_at(src[type + 2], 9, 8, offsetof(struct nm_key_type_head, def_datalen)))
        return -EOPNOTSUPP;
      if (!scs && !nm_load_at(src[22], 9, 8, 8))
        return -EOPNOTSUPP;
      unsigned int pair = scs ? 28 : 23;
      if (!nm_pair_store_at(src[pair], 9, 10, 31, 72) || !nm_load(src[callback], 3, 8)
          || inst_get_ldr_imm_rt(src[callback]) != (scs ? 22 : 8))
        return -EOPNOTSUPP;
      slot = inst_get_ldr_imm_imm(src[callback]);
    }
  }
  return slot >= sizeof(struct nm_key_type_head) && slot + sizeof(struct nm_key_callbacks) <= NM_KEY_TYPE_PROBE_SIZE
             ? slot
             : -EINVAL;
}

static int calculate_function_key_callbacks(void) {
  const uint32_t* reg = (const void*)kallsyms_lookup_name_by_suffix("register_key_type");
  const uint32_t* init = (const void*)kallsyms_lookup_name_by_suffix("key_instantiate_and_link");
  const uintptr_t* table = (const void*)kallsyms_lookup_name_by_suffix("key_type_user");
  uintptr_t compare = kallsyms_lookup_name_by_suffix("strcmp");
  const char* names[] = {"user_preparse", "user_free_preparse", "generic_key_instantiate"};
  uintptr_t targets[3];
  if (!reg || !init || !table || !compare)
    return -ENOENT;
  int rc = nm_check_key_name(reg, compare);
  if (rc)
    return rc;
  int expected = nm_find_key_callback_slot(init);
  if (expected < 0)
    return expected;
  for (unsigned int i = 0; i < 3; i++) {
    targets[i] = kallsyms_lookup_name_by_suffix(names[i]);
    if (!targets[i])
      return -ENOENT;
  }
  uintptr_t start = kallsyms_lookup_name("_stext"), end = kallsyms_lookup_name("_etext");
  int found = -ENOENT;
  for (unsigned int at = sizeof(struct nm_key_type_head);
       at + sizeof(struct nm_key_callbacks) <= NM_KEY_TYPE_PROBE_SIZE; at += sizeof(void*)) {
    bool match = true;
    for (unsigned int i = 0; i < 3; i++)
      if (!nm_code_matches(table[at / sizeof(void*) + i], targets[i], start, end)) {
        match = false;
        break;
      }
    if (!match)
      continue;
    if (found >= 0)
      return -EINVAL;
    found = at;
  }
  if (found < 0)
    return found;
  if (found != expected)
    return -EINVAL;
  struct_offset.key_callbacks = found;
  nm_log_info("layout: control key_callbacks=%d\n", found);
  return 0;
}

// unregister_key_type前17条：入口type保存在x19，list_del_init写回link的两个自指针。
// 固定形态逐条核对，BL只允许已确认的down_write和链表校验器，不跨未知clobber。
static int nm_find_key_type_link_legacy(const uint32_t* src, uintptr_t down_write, uintptr_t list_valid) {
  if (!src || !down_write || !list_valid)
    return -ENOENT;
  if (src[0] != 0xf800865eU || src[1] != 0xa9be7bfdU || src[2] != 0xa9014ff4U || src[3] != 0x910003fdU
      || !nm_move(src[4], 19, 0) || !nm_page_address(&src[5], 0) || !inst_is_bl(src[7])
      || (uintptr_t)&src[7] + inst_get_bl_label(src[7]) != down_write || !inst_is_add_imm(src[8])
      || !inst_get_add_imm_sf(src[8]) || inst_get_add_imm_rd(src[8]) != 20 || inst_get_add_imm_rn(src[8]) != 19
      || inst_get_add_imm_sh(src[8]) || !nm_move(src[9], 0, 20) || !inst_is_bl(src[10])
      || (uintptr_t)&src[10] + inst_get_bl_label(src[10]) != list_valid || !inst_is_tbz(src[11])
      || inst_get_tbz_rt(src[11]) || inst_get_tbz_bit(src[11]) || inst_get_tbz_label(src[11]) != 16)
    return -EOPNOTSUPP;
  int link = inst_get_add_imm_imm(src[8]);
  if (link < NM_KEY_TYPE_PROBE_SIZE || link > 4096 - sizeof(struct nm_key_type_tail) || link % 8)
    return -EINVAL;
  uint32_t pair = src[12];
  if (!inst_is_ldp(pair) || bit(pair, 26) || inst_get_ldp_size(pair) != 2 || inst_get_ldp_mode(pair) != 2
      || inst_get_ldp_rt(pair) != 9 || inst_get_ldp_rt2(pair) != 8 || inst_get_ldp_rn(pair) != 19
      || inst_get_ldp_imm(pair) != link || !nm_store_at(src[13], 3, 8, 9, 8) || !nm_store_at(src[14], 3, 9, 8, 0)
      || !nm_store_at(src[15], 3, 20, 19, link) || !nm_store_at(src[16], 3, 20, 19, link + 8))
    return -EINVAL;
  return link;
}

static int nm_find_key_type_link(const uint32_t* src, uintptr_t down_write, uintptr_t list_valid) {
  if (!src || !down_write)
    return -ENOENT;
  int legacy = nm_find_key_type_link_legacy(src, down_write, list_valid);
  if (legacy >= 0 || legacy == -EINVAL)
    return legacy;
  // GCC内联list_del_init，不要求并不存在的独立校验器；原type始终保存在x20。
  if (inst_is_adrp(src[3]) && inst_get_adrp_rd(src[3]) == 19 && nm_move(src[4], 20, 0)) {
    for (unsigned int i = 0; i < 3; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!inst_is_add_imm(src[5]) || !inst_get_add_imm_sf(src[5]) || inst_get_add_imm_rd(src[5]) != 19
        || inst_get_add_imm_rn(src[5]) != 19 || inst_get_add_imm_sh(src[5]) || !nm_add_at(src[6], 19, 19, 48)
        || !nm_move(src[7], 0, 19) || !inst_is_bl(src[8])
        || (uintptr_t)&src[8] + inst_get_bl_label(src[8]) != down_write || !nm_load(src[9], 3, 20)
        || !inst_is_add_imm(src[10]) || !inst_get_add_imm_sf(src[10]) || inst_get_add_imm_rn(src[10]) != 20
        || inst_get_add_imm_sh(src[10]) || !nm_load(src[11], 3, 20))
      return -EOPNOTSUPP;
    int link = inst_get_add_imm_imm(src[10]);
    int next = inst_get_ldr_imm_rt(src[9]), prev = inst_get_ldr_imm_rt(src[11]);
    int node = inst_get_add_imm_rd(src[10]);
    bool reordered = nm_move(src[12], 0, 19);
    unsigned int at = reordered ? 13 : 12;
    if (link < NM_KEY_TYPE_PROBE_SIZE || link > 4096 - sizeof(struct nm_key_type_tail) || link % 8
        || (reordered ? (next != 3 || prev != 2 || node != 1) : (next != 2 || prev != 1 || node != 0))
        || inst_get_ldr_imm_imm(src[9]) != link || inst_get_ldr_imm_imm(src[11]) != link + 8
        || !nm_store_at(src[at], 3, prev, next, 8) || !nm_store_at(src[at + 1], 3, next, prev, 0)
        || !nm_store_at(src[at + 2], 3, node, 20, link) || !nm_store_at(src[at + 3], 3, node, 20, link + 8))
      return -EINVAL;
    return link;
  }
  if (!list_valid)
    return -ENOENT;
  bool pac = inst_is_paciasp(src[0]);
  unsigned int call, pair, store;
  int node;
  if (pac) {
    for (unsigned int i = 1; i <= 5; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_page_address(&src[6], 20) || !nm_move(src[8], 19, 0) || !nm_move(src[9], 0, 20))
      return -EOPNOTSUPP;
    call = 10;
    pair = 14;
    store = 18;
    node = 21;
  } else {
    for (unsigned int i = 0; i < 3; i++)
      if (!nm_rule_entry_save(src[i]))
        return -EOPNOTSUPP;
    if (!nm_move(src[3], 19, 0) || !nm_page_address(&src[4], 0))
      return -EOPNOTSUPP;
    call = 6;
    pair = 11;
    store = 14;
    node = 20;
  }
  if (!inst_is_bl(src[call]) || (uintptr_t)&src[call] + inst_get_bl_label(src[call]) != down_write
      || !inst_is_add_imm(src[call + 1]) || !inst_get_add_imm_sf(src[call + 1])
      || inst_get_add_imm_rd(src[call + 1]) != node || inst_get_add_imm_rn(src[call + 1]) != 19
      || inst_get_add_imm_sh(src[call + 1]) || !nm_move(src[call + 2], 0, node) || !inst_is_bl(src[call + 3])
      || (uintptr_t)&src[call + 3] + inst_get_bl_label(src[call + 3]) != list_valid)
    return -EOPNOTSUPP;
  int link = inst_get_add_imm_imm(src[call + 1]);
  if (link < NM_KEY_TYPE_PROBE_SIZE || link > 4096 - sizeof(struct nm_key_type_tail) || link % 8)
    return -EINVAL;
  if (pac ? !nm_move(src[15], 0, 20)
          : (!inst_is_tbz(src[10]) || inst_get_tbz_rt(src[10]) || inst_get_tbz_bit(src[10])
             || inst_get_tbz_label(src[10]) != 16))
    return -EOPNOTSUPP;
  uint32_t load = src[pair];
  if (!inst_is_ldp(load) || bit(load, 26) || inst_get_ldp_size(load) != 2 || inst_get_ldp_mode(load) != 2
      || inst_get_ldp_rt(load) != 9 || inst_get_ldp_rt2(load) != 8 || inst_get_ldp_rn(load) != 19
      || inst_get_ldp_imm(load) != link || !nm_store_at(src[pac ? 16 : 12], 3, 8, 9, 8)
      || !nm_store_at(src[pac ? 17 : 13], 3, 9, 8, 0) || !nm_store_at(src[store], 3, node, 19, link)
      || !nm_store_at(src[store + 1], 3, node, 19, link + 8))
    return -EINVAL;
  return link;
}

static int calculate_function_key_type_size(void) {
  // key_type自己的注册入口验证class清零（或已核对的消除形态），不从mutex推断全局LOCKDEP。
  // 尾部契约仍为link + 空lock_class，无额外槽或强制对齐；不可见的厂商追加字段不在证明内。
  if (struct_offset.mutex_no_lockdep != 1 || (struct_offset.key_callbacks != 24 && struct_offset.key_callbacks != 32))
    return -EOPNOTSUPP;
  const uint32_t* reg = (const void*)kallsyms_lookup_name_by_suffix("register_key_type");
  const uint32_t* unreg = (const void*)kallsyms_lookup_name_by_suffix("unregister_key_type");
  uintptr_t compare = kallsyms_lookup_name_by_suffix("strcmp");
  uintptr_t down_write = kallsyms_lookup_name_by_suffix("down_write");
  uintptr_t list_valid = kallsyms_lookup_name_by_suffix("__list_del_entry_valid");
  const uint32_t* init = (const void*)kallsyms_lookup_name_by_suffix("key_instantiate_and_link");
  if (!reg || !unreg || !compare || !down_write || !init)
    return -ENOENT;
  if (nm_find_key_callback_slot(init) != struct_offset.key_callbacks)
    return -EOPNOTSUPP;
  int lock_call, class_call, class_offset;
  int registered = nm_find_key_registration(reg, compare, &lock_call, &class_call, &class_offset);
  if (registered < 0)
    return registered;
  if ((uintptr_t)&reg[lock_call] + inst_get_bl_label(reg[lock_call]) != down_write)
    return -EINVAL;
  int link = nm_find_key_type_link(unreg, down_write, list_valid);
  if (link < 0)
    return link;
  if (link != registered)
    return -EINVAL;
  if (class_call >= 0) {
    uintptr_t clear = kallsyms_lookup_name_by_suffix("memset");
    if (!clear)
      return -ENOENT;
    if ((uintptr_t)&reg[class_call] + inst_get_bl_label(reg[class_call]) != clear
        || class_offset != link + sizeof(struct nm_key_type_tail))
      return -EINVAL;
  }
  struct_offset.key_type_size = link + sizeof(struct nm_key_type_tail);
  nm_log_info("layout: key_type=%d (link=%d, verified no-lockdep tail contract)\n", struct_offset.key_type_size, link);
  return 0;
}
