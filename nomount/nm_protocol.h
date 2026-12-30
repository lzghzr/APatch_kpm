/* SPDX-License-Identifier: GPL-2.0-only */
/* Wire layout from maxsteeel/nomount kernel/src/nomount.h,
 * v22 bf1847f98fed382369c43bfd652cd93774b9b8e3; v23 ab93ee32a589ccb021257b3c1f280e058520d844;
 * v24 multipage descriptor 950d2ca6193d26fcd460e39397c31758e04d06ae,
 * unchanged at 76dd549067e6b17eab588fd16cb88984cbe1f517, checked 2026-12-28. */
#ifndef __NM_PROTOCOL_H
#define __NM_PROTOCOL_H

#define NOMOUNT_MAGIC_SIG 0x4E4F4D4F554E54ULL
#ifndef NM_KPM_VERSION
#ifdef MYKPM_VERSION
#define NM_KPM_VERSION MYKPM_VERSION
#else
#define NM_KPM_VERSION "2.4.1-20261228"
#endif
#endif
#define NM_CONTROL_VERSION "24 (KPM " NM_KPM_VERSION ")"

enum nm_command {
  NM_CMD_UNSPEC = 0,
  NM_CMD_GET_VERSION,
  NM_CMD_ADD_RULE,
  NM_CMD_DEL_RULE,
  NM_CMD_ADD_UID,
  NM_CMD_DEL_UID,
  NM_CMD_CLEAR_ALL,
  NM_CMD_CLEAR_RULES,
  NM_CMD_CLEAR_UIDS,
  NM_CMD_GET_LIST,
  NM_CMD_GET_UIDS,
  NM_CMD_BLOCK_ISOLATED_UIDS,
  NM_CMD_GET_ISOLATED_STATE,
};

struct nm_payload {
  u64 magic;
  u32 cmd;
  u32 target_uid;
  int status;
  u32 arg1;
  u32 data_size;
  char buffer[4068];
} __attribute__((packed));

struct nm_key_payload {
  u64 user_addr;
  u32 total_size;
  u32 flags;
} __attribute__((packed));

#define NM_MAX_PAYLOAD (1024U * 1024U)

struct nm_rule_hdr {
  u32 flags;
  u32 uid;
  u32 uid_end;
  u32 deny_start;
  u32 deny_end;
  u16 v_len;
  u16 r_len;
} __attribute__((packed));

struct nm_del_hdr {
  u32 uid;
  u32 uid_end;
  u32 deny_start;
  u32 deny_end;
  u16 v_len;
} __attribute__((packed));

_Static_assert(sizeof(struct nm_payload) == 4096, "NoMount payload ABI");
_Static_assert(offsetof(struct nm_payload, buffer) == 28, "NoMount payload header ABI");
_Static_assert(sizeof(struct nm_key_payload) == 16, "NoMount v24 key descriptor ABI");
_Static_assert(sizeof(struct nm_rule_hdr) == 24, "NoMount v22/v23 rule header ABI");
_Static_assert(sizeof(struct nm_del_hdr) == 18, "NoMount v22/v23 deletion header ABI");

#endif
