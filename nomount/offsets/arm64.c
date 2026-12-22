/* SPDX-License-Identifier: GPL-2.0-or-later */
static bool nm_load(uint32_t inst, int size, int rn) {
  return inst_is_ldr_imm(inst) && !bit(inst, 26) && inst_get_ldr_imm_opc(inst) == 1
         && inst_get_ldr_imm_size(inst) == size && inst_get_ldr_imm_rn(inst) == rn && inst_get_ldr_imm_rt(inst) != 31;
}

static bool nm_store(uint32_t inst, int size, int rn) {
  return inst_is_str_imm(inst) && !bit(inst, 26) && inst_get_str_imm_size(inst) == size
         && inst_get_str_imm_rn(inst) == rn;
}

static bool nm_move(uint32_t inst, int rd, int rm) {
  return inst_is_mov_reg(inst) && inst_get_mov_reg_sf(inst) && inst_get_mov_reg_rd(inst) == rd
         && inst_get_mov_reg_rm(inst) == rm;
}
static bool nm_load_at(uint32_t inst, int rd, int rn, int offset) {
  return nm_load(inst, 3, rn) && inst_get_ldr_imm_rt(inst) == rd && inst_get_ldr_imm_imm(inst) == offset;
}
static bool nm_move32(uint32_t inst, int rd, int rm) {
  return inst_is_mov_reg(inst) && !inst_get_mov_reg_sf(inst) && inst_get_mov_reg_rd(inst) == rd
         && inst_get_mov_reg_rm(inst) == rm;
}
static bool nm_add_at(uint32_t inst, int rd, int rn, int offset) {
  return inst_is_add_imm(inst) && inst_get_add_imm_sf(inst) && inst_get_add_imm_rd(inst) == rd
         && inst_get_add_imm_rn(inst) == rn && inst_get_add_imm_imm(inst) == offset;
}
static bool nm_zero64(uint32_t inst, int rd) {
  return nm_move(inst, rd, 31)
         || (inst_is_movz_imm(inst) && inst_get_movz_imm_sf(inst) && inst_get_movz_imm_rd(inst) == rd
             && !inst_get_movz_imm_hw(inst) && !inst_get_movz_imm_imm16(inst));
}
static bool nm_store_at(uint32_t inst, int size, int rt, int rn, int offset) {
  return nm_store(inst, size, rn) && inst_get_str_imm_rt(inst) == rt && inst_get_str_imm_imm(inst) == offset;
}
static bool nm_compare(uint32_t inst, int rn, int rm) {
  return inst_is_subs_reg(inst) && inst_get_subs_reg_sf(inst) && inst_get_subs_reg_rd(inst) == 31
         && inst_get_subs_reg_rn(inst) == rn && inst_get_subs_reg_rm(inst) == rm && !inst_get_subs_reg_shift(inst)
         && !inst_get_subs_reg_imm6(inst);
}
static bool nm_pair_store_at(uint32_t inst, int rt, int rt2, int rn, int offset) {
  return inst_is_stp(inst) && !bit(inst, 26) && inst_get_stp_size(inst) == 2 && inst_get_stp_mode(inst) == 2
         && inst_get_stp_rt(inst) == rt && inst_get_stp_rt2(inst) == rt2 && inst_get_stp_rn(inst) == rn
         && inst_get_stp_imm(inst) == offset;
}

static bool nm_frame_push(uint32_t inst, int size) {
  return inst_is_stp(inst) && !bit(inst, 26) && inst_get_stp_size(inst) == 2 && inst_get_stp_mode(inst) == 3
         && inst_get_stp_rt(inst) == 29 && inst_get_stp_rt2(inst) == 30 && inst_get_stp_rn(inst) == 31
         && inst_get_stp_imm(inst) == -size;
}

static bool nm_frame_save_19_23(const uint32_t* src) {
  return nm_frame_push(src[0], 64) && nm_store_at(src[1], 3, 23, 31, 16) && nm_add_at(src[2], 29, 31, 0)
         && nm_pair_store_at(src[3], 22, 21, 31, 32) && nm_pair_store_at(src[4], 20, 19, 31, 48);
}
