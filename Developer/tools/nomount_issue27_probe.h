/* SPDX-License-Identifier: GPL-2.0-only */
/* #27 宿主回放。只读入镜像数据，BTF 缺失、对象归属及 SDK 接线在宿主边界模拟。 */
#include "nm_rules.h"

static void check_key_roles(uint32_t* reg) {
  struct struct_offset saved = struct_offset;
  uint32_t original[23];
  memcpy(original, reg, sizeof(original));
  const unsigned int fields[][2] = {{13, 0}, {14, 0},  {14, 5}, {15, 0},  {15, 5},
                                    {16, 5}, {16, 16}, {18, 0}, {19, 16}, {21, 16}};
  // 同一对象的全部引用一起换名，穷举 x20..x22 的六种排列。再逐一破坏单个引用。
  for (unsigned int list = 20; list <= 22; list++) {
    for (unsigned int cursor = 20; cursor <= 22; cursor++) {
      if (list == cursor)
        continue;
      unsigned int map[] = {63 - list - cursor, list, cursor};
      for (unsigned int i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        unsigned int at = fields[i][0], shift = fields[i][1], from = (original[at] >> shift) & 31;
        assert(from >= 20 && from <= 22);
        reg[at] = (reg[at] & ~(31U << shift)) | (map[from - 20] << shift);
      }
      bool accepted = (list == 21 && cursor == 22) || (list == 22 && cursor == 20);
      struct_offset.key_callbacks = -1;
      int rc = calculate_function_key_callbacks();
      assert(accepted ? !rc && struct_offset.key_callbacks == 24 : rc < 0 && struct_offset.key_callbacks == -1);
      if (accepted) {
        for (unsigned int i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
          reg[fields[i][0]] ^= 1U << fields[i][1];
          assert(calculate_function_key_callbacks() < 0);
          reg[fields[i][0]] ^= 1U << fields[i][1];
        }
      }
      memcpy(reg, original, sizeof(original));
    }
  }
  const unsigned int mutations[][2] = {{0, 0},  {1, 0},  {3, 10}, {4, 0},  {5, 16},  {6, 10}, {9, 0}, {12, 0},
                                       {17, 0}, {17, 5}, {19, 0}, {20, 5}, {20, 15}, {21, 0}, {22, 0}};
  for (unsigned int i = 0; i < sizeof(mutations) / sizeof(mutations[0]); i++) {
    reg[mutations[i][0]] ^= 1U << mutations[i][1];
    struct_offset.key_callbacks = -1;
    assert(nm_prepare_control_layout() < 0 && struct_offset.key_callbacks == -1);
    memcpy(reg, original, sizeof(original));
  }
  uintptr_t* callbacks = (void*)(kallsyms_lookup_name("key_type_user") + 24);
  for (unsigned int i = 0; i < 3; i++) {
    uintptr_t target = callbacks[i];
    callbacks[i] = callbacks[(i + 1) % 3];
    assert(calculate_function_key_callbacks() < 0);
    callbacks[i] = target;
  }
  struct_offset = saved;
  assert(!nm_prepare_control_layout());
}

typedef struct {
  union {
    uint64_t args[6];
    struct {
      uint64_t arg0, arg1, arg2, arg3;
    };
  };
  int skip_origin;
  uint64_t ret;
} hook_fargs2_t, hook_fargs3_t, hook_fargs4_t, hook_fargs5_t, hook_fargs6_t;
typedef int hook_err_t;
static void* managed;
static bool nm_is_virtual_inode(struct inode* inode) { return inode == managed; }

static int list_btf = -ENODATA, remove_btf = -ENODATA;
static int calculate_btf_xattr_internal_list(bool* unavailable) {
  *unavailable = list_btf == -ENODATA;
  return list_btf;
}
static int calculate_btf_xattr_remove(int context, bool* unavailable) {
  *unavailable = remove_btf == -ENODATA;
  return remove_btf;
}
static int calculate_btf_mutation(bool* unavailable) {
  *unavailable = true;
  return -ENODATA;
}
#define calculate_btf_xattr_read(c, u) calculate_btf_mutation(u)
#define calculate_btf_xattr_acl(c, u) calculate_btf_mutation(u)
#define calculate_btf_xattr_write(c, u) calculate_btf_mutation(u)
#define calculate_btf_xattr_remove_acl(c, u) calculate_btf_mutation(u)

static unsigned int installed, fail_at;
static hook_err_t hook_wrap(void* target, int count, void* before, void* after, void* data) {
  const char* names[] = {"vfs_getxattr",         "vfs_listxattr",         "vfs_setxattr",         "listxattr",
                         "vfs_removexattr",      "security_inode_unlink", "security_inode_rmdir", "security_inode_link",
                         "security_inode_rename"};
  const int counts[] = {4, 3, 5, 3, 2, 2, 2, 3, 5};
  assert(installed < 9 && count == counts[installed] && before && !after && !data);
  assert((uintptr_t)target == kallsyms_lookup_name_by_suffix(names[installed]));
  if (installed + 1 == fail_at)
    return -1;
  installed++;
  return 0;
}
#define hook_wrap3(t, b, a, d) hook_wrap(t, 3, b, a, d)
#define hook_wrap4(t, b, a, d) hook_wrap(t, 4, b, a, d)
// clang-format off
#include "nm_xattr.c"
#include "nm_xattr_write.c"
#include "nm_xattr_extra.c"
#include "nm_mutation.c"
// clang-format on
static int nm_control_prepare_inodes(void);

// 保留六条序言的 list 和 security 正例。只在宿主副本内移动 BL，两个分支分别核对跳距。
static void check_list_families(void) {
  uint32_t* list = (void*)kallsyms_lookup_name_by_suffix("listxattr");
  uint32_t* security = (void*)kallsyms_lookup_name_by_suffix("security_inode_listxattr");
  uint32_t original[25], prefix[9];
  memcpy(original, list, sizeof(original));
  memcpy(prefix, security, sizeof(prefix));
  assert(calculate_function_xattr_internal_list(0) < 0);
  memmove(list + 6, list + 5, 19 * 4);
  list[5] = 0xa90467f8;  // stp x24,x25,[sp,#64]
  list[0] = 0xa9bb7bfd;  // stp x29,x30,[sp,#-80]!
  list[11] = original[11];
  list[12] = original[10];
  list[16]--;
  list[17] -= (268 - 236) / 4 * 32;
  list[24]--;
  memcpy(security, list, 6 * 4);
  memcpy(security + 6, prefix + 3, 3 * 4);
  security[8] += (108 - 48) / 4 * 32;
  assert(!calculate_function_xattr_internal_list(0));
  assert(calculate_function_xattr_readonly_pair() < 0);
  for (unsigned int i = 0; i < 34; i++) {
    uint32_t* at = i < 25 ? list + i : security + i - 25;
    uint32_t word = *at;
    *at = 0;
    assert(calculate_function_xattr_internal_list(0) < 0);
    *at = word;
  }
  memcpy(list, original, sizeof(original));
  memcpy(security, prefix, sizeof(prefix));
}

static void check_readonly(void) {
  assert(!nm_setattr_layout.lock_kind && nm_setattr_status == -EOPNOTSUPP
         && nm_setattr_derivation_status == -EOPNOTSUPP);
  assert(!struct_offset.getattr_context_kind && !struct_offset.permission_abi);
  assert(struct_offset.iop_getattr == offsetof(struct nm_inode_android_link_prefix, getattr));
  check_list_families();
  assert(!calculate_function_xattr_readonly_pair());
  assert(nm_control_prepare_inodes() == -ENODEV);
  nm_xattr_resident = true;
  assert(!nm_activate_xattr_reads_locked() && !nm_activate_xattr_writes_locked());
  assert(installed == 3 && nm_xattr_write_status == -EOPNOTSUPP);
  redirect_from = "mutex_lock";
  redirect_to = "down_write";
  assert(!nm_prepare_setattr() && nm_setattr_status == -EOPNOTSUPP && nm_setattr_derivation_status == -EINVAL);
  redirect_from = redirect_to = NULL;
  assert(nm_control_prepare_inodes() == -EINVAL && installed == 3);
  assert(!nm_prepare_setattr() && nm_setattr_derivation_status == -EOPNOTSUPP);
  const int conflicts[] = {-EINVAL, -ENODATA, -EIO, 0};
  for (unsigned int i = 0; i < sizeof(conflicts) / sizeof(conflicts[0]); i++) {
    nm_setattr_derivation_status = conflicts[i];
    assert(nm_control_prepare_inodes() == (conflicts[i] ? conflicts[i] : -EINVAL));
    assert(installed == 3 && !nm_xattr_extra_ready && !nm_xattr_remove_target);
  }
  nm_setattr_derivation_status = -EOPNOTSUPP;
  remove_btf = -EINVAL;
  assert(nm_control_prepare_inodes() == -EINVAL);
  remove_btf = -ENODATA;
  list_btf = -EIO;
  assert(nm_control_prepare_inodes() == -EIO);
  list_btf = 0;
  assert(nm_control_prepare_inodes() == -EOPNOTSUPP);
  list_btf = -ENODATA;
  nm_xattr_write_status = 0;
  assert(nm_control_prepare_inodes() == -EOPNOTSUPP);
  nm_xattr_write_status = -EOPNOTSUPP;
  struct_offset.permission_abi = 1;
  assert(nm_control_prepare_inodes() == -EOPNOTSUPP);
  struct_offset.permission_abi = 0;
  redirect_from = "__vfs_removexattr";
  assert(nm_control_prepare_inodes() == -ENOENT);
  redirect_to = "xattr_permission";
  assert(nm_control_prepare_inodes() == -EINVAL);
  redirect_from = "__vfs_removexattr_locked";
  assert(nm_control_prepare_inodes() == -EOPNOTSUPP);
  redirect_from = "vfs_remove_acl";
  assert(nm_control_prepare_inodes() == -EOPNOTSUPP);
  redirect_from = "listxattr";
  redirect_to = "vfs_listxattr";
  assert(nm_control_prepare_inodes() == -EINVAL);
  redirect_from = redirect_to = NULL;
  assert(installed == 3 && !nm_xattr_remove_target);

  // 每个前缀单独破坏一条指令，调用目标和控制流保留原 PC；每次恢复后再测下一项。
  const char* names[] = {"vfs_removexattr", "listxattr", "security_inode_removexattr", "security_inode_listxattr"};
  const unsigned int lengths[] = {23, 25, 7, 6};
  for (unsigned int i = 0; i < 4; i++) {
    uint32_t* code = (void*)kallsyms_lookup_name_by_suffix(names[i]);
    assert(code);
    for (unsigned int at = 0; at < lengths[i]; at++) {
      uint32_t word = code[at];
      code[at] = 0xd503201f;  // NOP
      assert(nm_control_prepare_inodes() < 0 && !nm_xattr_remove_target && installed == 3);
      code[at] = word;
    }
  }
  const unsigned int cases[][3] = {{0, 4, 5},   {0, 6, 5},  {0, 9, 0},   {0, 11, 24}, {0, 12, 5}, {0, 14, 0},
                                   {0, 17, 0},  {0, 19, 5}, {0, 21, 16}, {0, 22, 0},  {1, 7, 5},  {1, 8, 10},
                                   {1, 10, 12}, {1, 12, 5}, {1, 15, 0},  {1, 16, 5},  {1, 18, 0}, {1, 21, 1},
                                   {1, 23, 0},  {2, 5, 10}, {2, 6, 19},  {3, 3, 5},   {3, 5, 5}};
  for (unsigned int i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    uint32_t* code = (void*)kallsyms_lookup_name_by_suffix(names[cases[i][0]]);
    code[cases[i][1]] ^= 1U << cases[i][2];
    assert(nm_control_prepare_inodes() < 0 && installed == 3 && !nm_xattr_extra_ready);
    code[cases[i][1]] ^= 1U << cases[i][2];
  }

  assert(struct_offset.inode_private >= 0 && struct_offset.inode_private < 2048);
  void* storage[256] = {0};
  managed = storage;
  struct nm_dentry_head view = {.d_inode = managed}, source = {.d_inode = (void*)&source};
  struct nm_inode_info info = {.r_path = {.mnt = (void*)&source, .dentry = (void*)&source}, .initialized = true};
  storage[struct_offset.inode_private / sizeof(void*)] = &info;
  hook_fargs3_t list = {.args = {(uintptr_t)&view, 0, 0}};
  // 缺来源时先破坏 security 见证，确保判定已进入成对核验。
  nm_setattr_derivation_status = -ENOENT;
  redirect_from = "security_inode_listxattr";
  assert(nm_control_prepare_inodes() == -ENOENT && installed == 3);
  redirect_from = NULL;
  nm_setattr_derivation_status = -EOPNOTSUPP;
  fail_at = 4;
  assert(nm_control_prepare_inodes() == -EOPNOTSUPP && installed == 3);
  assert(nm_xattr_remove_target && !nm_xattr_extra_ready);
  fail_at = 5;
  assert(nm_control_prepare_inodes() == -EOPNOTSUPP && installed == 4 && !nm_xattr_extra_ready);
  nm_xattr_internal_list3(&list, NULL);
  assert(list.skip_origin && (int)list.ret == -EOPNOTSUPP);
  fail_at = 0;
  assert(!nm_control_prepare_inodes() && installed == 9 && nm_xattr_extra_ready && nm_mutation_ready);
  assert(!nm_control_prepare_inodes() && installed == 9);
  for (unsigned int n = 0; n < 2; n++) {
    list = (hook_fargs3_t){.args = {(uintptr_t)&view, n ? 123 : 0, n ? 256 : 0}};
    nm_xattr_internal_list3(&list, NULL);
    assert(!list.skip_origin && list.args[0] == (uintptr_t)&source);
    assert(list.args[1] == (n ? 123 : 0) && list.args[2] == (n ? 256 : 0));
  }
  hook_fargs2_t remove = {.args = {(uintptr_t)&view, (uintptr_t)"user.test"}};
  hook_fargs5_t set = remove;
  nm_xattr_remove2(&remove, NULL);
  nm_xattr_set5(&set, NULL);
  assert(remove.skip_origin && (int)remove.ret == -EOPNOTSUPP && remove.args[0] == (uintptr_t)&view);
  assert(set.skip_origin && (int)set.ret == -EOPNOTSUPP && set.args[0] == (uintptr_t)&view);
  remove = (hook_fargs2_t){.args = {(uintptr_t)&source}};
  nm_xattr_remove2(&remove, NULL);
  assert(!remove.skip_origin && remove.args[0] == (uintptr_t)&source);
  managed = NULL;
}
