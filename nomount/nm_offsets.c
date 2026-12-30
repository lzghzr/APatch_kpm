/* SPDX-License-Identifier: GPL-2.0-or-later */
struct struct_offset {
  int16_t file_inode_ops;
  int16_t file_mapping;
  int16_t inode_superblock;
  int16_t inode_number;
  int16_t inode_nlink;
  int16_t inode_size;
  int16_t dentry_ops;
  int16_t file_ops_size;
  int16_t inode_ops_size;
  int16_t super_ops_size;
  int16_t dentry_ops_size;
  int16_t key_type_size;
  int16_t inode_private;
  int16_t file_private;
  int16_t file_position;
  int16_t file_flags;
  int16_t file_cred;
  int16_t fop_open;
  int16_t fop_release;
  int16_t fop_mmap;
  int16_t fop_splice_read;
  int16_t inode_file_ops;
  int16_t inode_data;
  int16_t inode_data_size;
  int16_t inode_hash;
  int16_t inode_blocks;
  int16_t iop_getattr;
  int16_t sop_drop_inode;
  int16_t sop_evict_inode;
  int16_t dentry_lock;
  int16_t fop_iterate;
  int16_t fop_iterate_shared;
  int16_t dop_init;
  int16_t dop_release;
  int16_t mutex_size;
  int16_t mutex_no_lockdep;
  int16_t key_callbacks;
  int16_t key_preparse_data;
  int16_t getattr_callback_args;
  int16_t getattr_function_args;
  int16_t kstat_inode_first;
  int16_t name_hash_args;
  int16_t permission_abi;
  int16_t fillattr_abi;
  int16_t getattr_context_kind;
  int16_t dir_actor_abi;
  int16_t file_layout;
  int16_t file_operations;
  int16_t file_path;
  int16_t inode_times_layout;
  int16_t fop_io_bias;
};

volatile struct struct_offset struct_offset __attribute__((section(".data.re_offsets"), used)) = {
    .file_inode_ops = -1,
    .file_mapping = -1,
    .inode_superblock = -1,
    .inode_number = -1,
    .inode_nlink = -1,
    .inode_size = -1,
    .dentry_ops = -1,
    .file_ops_size = -1,
    .inode_ops_size = -1,
    .super_ops_size = -1,
    .dentry_ops_size = -1,
    .key_type_size = -1,
    .inode_private = -1,
    .file_private = -1,
    .file_position = -1,
    .file_flags = -1,
    .file_cred = -1,
    .fop_open = -1,
    .fop_release = -1,
    .fop_mmap = -1,
    .fop_splice_read = -1,
    .inode_file_ops = -1,
    .inode_data = -1,
    .inode_data_size = -1,
    .inode_hash = -1,
    .inode_blocks = -1,
    .iop_getattr = -1,
    .sop_drop_inode = -1,
    .sop_evict_inode = -1,
    .dentry_lock = -1,
    .fop_iterate = -1,
    .fop_iterate_shared = -1,
    .dop_init = -1,
    .dop_release = -1,
    .mutex_size = -1,
    .mutex_no_lockdep = -1,
    .key_callbacks = -1,
    .key_preparse_data = -1,
    .getattr_callback_args = -1,
    .getattr_function_args = -1,
    .kstat_inode_first = -1,
    .name_hash_args = -1,
    .permission_abi = -1,
    .fillattr_abi = -1,
    .getattr_context_kind = -1,
    .dir_actor_abi = -1,
    .file_layout = -1,
    .file_operations = -1,
    .file_path = -1,
    .inode_times_layout = -1,
    .fop_io_bias = -1,
};

// 仅在确认BTF不可用后启用自建清零表容量；精确类型尺寸字段仍保持原语义。
static bool nm_owned_operation_fallback;

static int nm_operation_size(enum nm_ops_kind kind) {
  switch (kind) {
    case NM_FILE_OPS:
      return struct_offset.file_ops_size;
    case NM_INODE_OPS:
      return struct_offset.inode_ops_size;
    case NM_SUPER_OPS:
      return struct_offset.super_ops_size;
    case NM_DENTRY_OPS:
      return struct_offset.dentry_ops_size;
    case NM_KEY_TYPE:
      return struct_offset.key_type_size;
  }
  return -EINVAL;
}

static int nm_owned_operation_size(enum nm_ops_kind kind) {
  int size = nm_operation_size(kind);
#ifndef CONFIG_KPM_BASELINES
  // 动态自建表的容量门控与原表精确复制分开；已知超界不能退回清零容量。
  if ((kind == NM_INODE_OPS || kind == NM_DENTRY_OPS || kind == NM_KEY_TYPE) && size > NM_OWNED_OPERATIONS_CAPACITY)
    return -E2BIG;
#endif
  if (size == -1 && nm_owned_operation_fallback
      && (kind == NM_INODE_OPS || kind == NM_DENTRY_OPS || kind == NM_KEY_TYPE))
    return NM_OWNED_OPERATIONS_CAPACITY;
  return size;
}

// int保留原始停止值；bool的true表示继续，错误由原生actor所属对象保存。
static int nm_dir_emit(struct nm_dir_context* context, const char* name, int length, int64_t offset, u64 number,
                       unsigned int type) {
  if (struct_offset.dir_actor_abi == 0)
    return context->actor(context, name, length, offset, number, type);
  if (struct_offset.dir_actor_abi == 1)
    return context->actor_bool(context, name, length, offset, number, type) ? 0 : -ENOSPC;
  return -EOPNOTSUPP;
}

static int nm_name_hash_arguments(void) { return struct_offset.name_hash_args; }

// 虚拟路径不继承源挂载的 nosuid 约束，因此不暴露源 SUID/SGID。
static u16 nm_virtual_mode(u16 mode) { return mode & ~06000U; }

static void nm_set_stat_identity(struct kstat* stat, u64 ino, u32 dev) {
  if (struct_offset.kstat_inode_first == 1) {
    struct nm_kstat_inode_first* attributes = (void*)stat;
    attributes->ino = ino;
    attributes->dev = dev;
    attributes->mode = nm_virtual_mode(attributes->mode);
  } else {
    struct nm_kstat_prefix* attributes = (void*)stat;
    attributes->ino = ino;
    attributes->dev = dev;
    attributes->mode = nm_virtual_mode(attributes->mode);
  }
}

static struct nm_key_callbacks* nm_key_callback_table(void* table) {
  return (void*)((uintptr_t)table + struct_offset.key_callbacks);
}
static const struct nm_key_data* nm_key_preparse_input(const struct key_preparsed_payload* prep) {
  return (const void*)((uintptr_t)prep + struct_offset.key_preparse_data);
}

static int nm_validate_control_layout(void) {
  int key_capacity = nm_owned_operation_size(NM_KEY_TYPE);
#ifndef CONFIG_KPM_BASELINES
  if (key_capacity == -E2BIG)
    return key_capacity;
#endif
  if (struct_offset.mutex_size < 0 || struct_offset.mutex_no_lockdep < 0 || struct_offset.key_callbacks < 0
      || struct_offset.key_preparse_data < 0)
    return -ENOENT;
  if (struct_offset.mutex_no_lockdep != 1)
    return -EOPNOTSUPP;  // 含lockdep的mutex还需要原生动态class key注册。
  if (!struct_offset.mutex_size || struct_offset.mutex_size > 4096 || struct_offset.mutex_size % 8 || key_capacity <= 0
      || key_capacity > 4096 || key_capacity % 8 || struct_offset.key_callbacks < sizeof(struct nm_key_type_head)
      || struct_offset.key_callbacks % 8 || struct_offset.key_callbacks + sizeof(struct nm_key_callbacks) > key_capacity
      || struct_offset.key_preparse_data % 8 || struct_offset.key_preparse_data > 4096 - sizeof(struct nm_key_data))
    return -EINVAL;
  return 0;
}

static struct inode* nm_file_inode(const void* file) {
  const struct nm_file_inode_ops* objects = (const void*)((uintptr_t)file + struct_offset.file_inode_ops);
  return objects->f_inode;
}

static const void* nm_file_ops(const void* file) {
  int at = struct_offset.file_layout == NM_FILE_FIELDS
               ? struct_offset.file_operations
               : struct_offset.file_inode_ops + offsetof(struct nm_file_inode_ops, f_op);
  return *(void* const*)((uintptr_t)file + at);
}

static int nm_file_path_offset(const struct struct_offset* offsets) {
  return offsets->file_layout == NM_FILE_FIELDS
             ? offsets->file_path
             : offsets->file_inode_ops - (int)offsetof(struct nm_file_path_inode_ops, f_inode);
}

static int nm_file_io_start(const struct struct_offset* offsets) {
  return offsetof(struct nm_file_io_ops, llseek) + offsets->fop_io_bias;
}
static int nm_file_io_end(const struct struct_offset* offsets) {
  return nm_file_io_start(offsets) + sizeof(struct nm_file_io_callbacks);
}
static const struct nm_file_io_callbacks* nm_file_io(const void* table) {
  return table ? (const void*)((uintptr_t)table + nm_file_io_start((const void*)&struct_offset)) : NULL;
}

static void* nm_file_mapping(const void* file) { return *(void* const*)((uintptr_t)file + struct_offset.file_mapping); }

static struct super_block* nm_inode_superblock(const void* inode) {
  return *(struct super_block* const*)((uintptr_t)inode + struct_offset.inode_superblock);
}

static u64 nm_inode_number(const void* inode) { return *(const u64*)((uintptr_t)inode + struct_offset.inode_number); }

static u32 nm_inode_nlink(const void* inode) { return *(const u32*)((uintptr_t)inode + struct_offset.inode_nlink); }

static int64_t nm_inode_size(const void* inode) {
  return __atomic_load_n((const int64_t*)((uintptr_t)inode + struct_offset.inode_size), __ATOMIC_RELAXED);
}

// ARM64：已验证 i_size 为 8 字节对齐。只同步这个字段，不覆盖并发更新的时间戳。
static void nm_refresh_inode_size(void* destination, const void* source) {
  int64_t* target = (int64_t*)((uintptr_t)destination + struct_offset.inode_size);
  int64_t observed = __atomic_load_n(target, __ATOMIC_ACQUIRE);
  // 先读视图再取源样本。另一 FD 已更新视图时丢弃旧样本；即使 CAS 成功，
  // 也复查一次源长度（并发截断可能刚好回到原值）。持续变化时不循环等待稳定。
  for (unsigned int pass = 0; pass < 2; pass++) {
    int64_t size = nm_inode_size(source);
    if (size == observed)
      return;
    if (__atomic_compare_exchange_n(target, &observed, size, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
      observed = size;
  }
}

static void nm_copy_inode_size_times(void* destination, const void* source) {
  void* target = (void*)((uintptr_t)destination + struct_offset.inode_size);
  const void* original = (const void*)((uintptr_t)source + struct_offset.inode_size);
  // setattr 也会写已发布的 inode；避免整块复制跨过并发刷新的 i_size。
  __atomic_store_n((int64_t*)target, nm_inode_size(source), __ATOMIC_RELEASE);
  if (struct_offset.inode_times_layout == NM_SPLIT_TIMES) {
    struct nm_inode_split_size_times* to = target;
    const struct nm_inode_split_size_times* from = original;
    for (unsigned int i = 0; i < 3; i++) {
      to->seconds[i] = from->seconds[i];
      to->nanoseconds[i] = from->nanoseconds[i];
    }
  } else {
    struct nm_inode_size_times* to = target;
    const struct nm_inode_size_times* from = original;
    to->i_atime = from->i_atime;
    to->i_mtime = from->i_mtime;
    to->i_ctime = from->i_ctime;
  }
}

static bool nm_inode_size_times_equal(const void* first, const void* second) {
  if (nm_inode_size(first) != nm_inode_size(second))
    return false;
  const void* a = (const void*)((uintptr_t)first + struct_offset.inode_size);
  const void* b = (const void*)((uintptr_t)second + struct_offset.inode_size);
  if (struct_offset.inode_times_layout == NM_SPLIT_TIMES) {
    const struct nm_inode_split_size_times* x = a;
    const struct nm_inode_split_size_times* y = b;
    for (unsigned int i = 0; i < 3; i++)
      if (x->seconds[i] != y->seconds[i] || x->nanoseconds[i] != y->nanoseconds[i])
        return false;
    return true;
  }
  const unsigned int start = offsetof(struct nm_inode_size_times, i_atime);
  return !memcmp((const char*)a + start, (const char*)b + start, sizeof(struct nm_inode_size_times) - start);
}

static const void* nm_dentry_ops(const void* dentry) {
  return *(void* const*)((uintptr_t)dentry + struct_offset.dentry_ops);
}

static struct inode* nm_dentry_inode(const void* dentry) { return ((const struct nm_dentry_head*)dentry)->d_inode; }

static u16 nm_inode_mode(const void* inode) { return ((const struct nm_inode_owner_prefix*)inode)->i_mode; }

static int validate_offsets(void) {
  if (struct_offset.file_layout != NM_FILE_COMMON && struct_offset.file_layout != NM_FILE_FIELDS)
    return -EOPNOTSUPP;
  if (struct_offset.file_inode_ops < 0 || struct_offset.file_mapping < 0 || struct_offset.inode_superblock < 0
      || struct_offset.inode_number < 0 || struct_offset.inode_nlink < 0 || struct_offset.inode_size < 0
      || struct_offset.dentry_ops < 0)
    return -ENOENT;
  if (struct_offset.file_inode_ops % 8 || struct_offset.file_mapping % 8 || struct_offset.inode_superblock % 8
      || struct_offset.inode_number % 8 || struct_offset.inode_nlink % 4 || struct_offset.inode_size % 8
      || struct_offset.dentry_ops % 8)
    return -EINVAL;
  return 0;
}

static void* nm_inode_private(const void* inode) {
  return __atomic_load_n((void* const*)((uintptr_t)inode + struct_offset.inode_private), __ATOMIC_ACQUIRE);
}
static void* nm_file_private(const void* file) { return *(void* const*)((uintptr_t)file + struct_offset.file_private); }
static void nm_set_file_private(void* file, void* value) {
  *(void**)((uintptr_t)file + struct_offset.file_private) = value;
}
static int64_t* nm_file_position(void* file) { return (void*)((uintptr_t)file + struct_offset.file_position); }
static u32 nm_file_flags(const void* file) { return *(const u32*)((uintptr_t)file + struct_offset.file_flags); }
static const void* nm_file_cred(const void* file) { return *(void* const*)((uintptr_t)file + struct_offset.file_cred); }
static void* nm_fop(const void* file, int offset) {
  const void* ops = nm_file_ops(file);
  return ops ? *(void* const*)((uintptr_t)ops + offset) : NULL;
}
static void nm_set_fop(void* ops, int offset, void* callback) { *(void**)((uintptr_t)ops + offset) = callback; }
static void nm_inode_mmap_ready(void* inode) {
  // S_PRIVATE = 512，目标 fs.h；保留同时更新的其他 flags 位。
  __atomic_fetch_and(&((struct nm_inode_owner_prefix*)inode)->i_flags, ~512U, __ATOMIC_RELAXED);
}

static struct nm_inode_ops_mapping* nm_inode_objects(void* inode) {
  return (void*)((uintptr_t)inode + struct_offset.inode_superblock - offsetof(struct nm_inode_ops_mapping, i_sb));
}
static const void* nm_inode_ops(void* inode) {
  return __atomic_load_n(&nm_inode_objects(inode)->i_op, __ATOMIC_ACQUIRE);
}
static const void* nm_inode_file_ops(void* inode) {
  return __atomic_load_n((const void**)((uintptr_t)inode + struct_offset.inode_file_ops), __ATOMIC_ACQUIRE);
}
static void nm_publish_inode_ops(void* inode, const void* iops, const void* fops) {
  __atomic_store_n((const void**)((uintptr_t)inode + struct_offset.inode_file_ops), fops, __ATOMIC_RELEASE);
  __atomic_store_n(&nm_inode_objects(inode)->i_op, iops, __ATOMIC_RELEASE);
}
static struct nm_dentry_ops_data* nm_dentry_objects(void* dentry) {
  return (void*)((uintptr_t)dentry + struct_offset.dentry_ops);
}
static void* nm_dentry_lock_address(void* dentry) { return (void*)((uintptr_t)dentry + struct_offset.dentry_lock); }
static void nm_publish_dentry_ops(void* dentry, const void* ops, bool owned) {
  struct nm_dentry_head* head = dentry;
  unsigned int flags = head->d_flags;
  if (owned)
    flags &= ~(0x1U | 0x2U | 0x8U | 0x10U | 0x04000000U);  // HASH / COMPARE / DELETE / PRUNE / REAL。
  flags |= 0x4U | 0x800U;                                  // REVALIDATE / WEAK_REVALIDATE。
  // 调用者持 d_lock；先发布操作表，再以 release 一次发布使 VFS 调用它的标志。
  __atomic_store_n(&nm_dentry_objects(dentry)->d_op, ops, __ATOMIC_RELEASE);
  __atomic_store_n(&head->d_flags, flags, __ATOMIC_RELEASE);
}
static void* nm_inode_mapping(void* inode) { return nm_inode_objects(inode)->i_mapping; }
static void* nm_inode_data(void* inode) { return (void*)((uintptr_t)inode + struct_offset.inode_data); }
static void nm_reset_inode_mapping(void* inode) { nm_inode_objects(inode)->i_mapping = nm_inode_data(inode); }
static bool nm_inode_unhashed(void* inode) {
  // hlist_node::pprev 是第二个指针；只判断是否入哈希，不遍历原生链表。
  return !*((void**)((uintptr_t)inode + struct_offset.inode_hash) + 1);
}
static const void* nm_super_ops(void* sb) {
  return __atomic_load_n(&((struct nm_super_head*)sb)->s_op, __ATOMIC_ACQUIRE);
}
static bool nm_publish_super_ops(void* sb, const void** expected, const void* table) {
  return __atomic_compare_exchange_n(&((struct nm_super_head*)sb)->s_op, expected, table, false, __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE);
}
static void* nm_operation_callback(const void* table, int offset) {
  return table ? *(void* const*)((uintptr_t)table + offset) : NULL;
}
static void nm_set_operation_callback(void* table, int offset, void* callback) {
  *(void**)((uintptr_t)table + offset) = callback;
}
static void nm_set_inode_private(void* inode, void* private) {
  __atomic_store_n((void**)((uintptr_t)inode + struct_offset.inode_private), private, __ATOMIC_RELEASE);
}
static const struct nm_path* nm_file_path(void* file) {
  return (void*)((uintptr_t)file + nm_file_path_offset((const void*)&struct_offset));
}

// 新建的纯虚拟目录保留原生嵌入映射；时间继承创建时的父目录，权限为 root:root 0755。
static void nm_initialize_directory_inode(void* inode, void* parent, u64 number, const void* iops, const void* fops) {
  struct nm_inode_owner_prefix* owner = inode;
  owner->i_mode = 0040755;
  owner->i_uid = 0;
  owner->i_gid = 0;
  owner->i_opflags |= 0x0004U;
  owner->i_flags |= 512U | 2U | 128U | 4096U;
  *(u64*)((uintptr_t)inode + struct_offset.inode_number) = number;
  nm_copy_inode_size_times(inode, parent);
  *(int64_t*)((uintptr_t)inode + struct_offset.inode_size) = 4096;
  *(u64*)((uintptr_t)inode + struct_offset.inode_blocks) = 8;
  nm_publish_inode_ops(inode, iops, fops);
}
// 新 inode 解锁／发布前使用；原生锁、链表、引用和 i_data 保持原样。
static void nm_copy_backing_inode_attributes(void* inode, void* backing, u64 number) {
  struct nm_inode_owner_prefix* owner = inode;
  const struct nm_inode_owner_prefix* real = backing;
  owner->i_mode = nm_virtual_mode(real->i_mode);
  owner->i_uid = real->i_uid;
  owner->i_gid = real->i_gid;
  owner->i_opflags |= 0x0004U;                 // IOP_NOFOLLOW；链接物化在发布前清除此位。
  owner->i_flags |= 512U | 2U | 128U | 4096U;  // S_PRIVATE / NOATIME / NOCMTIME / NOSEC。
  *(u64*)((uintptr_t)inode + struct_offset.inode_number) = number;
  nm_copy_inode_size_times(inode, backing);
  *(u64*)((uintptr_t)inode + struct_offset.inode_blocks) =
      *(const u64*)((uintptr_t)backing + struct_offset.inode_blocks);
}

static void nm_initialize_backing_directory_inode(void* inode, void* backing, u64 number, const void* iops,
                                                  const void* fops) {
  nm_copy_backing_inode_attributes(inode, backing, number);
  // 目录使用自己的 i_data；backing路径由info独立的path引用保活。
  nm_publish_inode_ops(inode, iops, fops);
}

static void nm_initialize_file_inode(void* inode, void* backing, u64 number, void* private, const void* iops,
                                     const void* fops) {
  nm_copy_backing_inode_attributes(inode, backing, number);
  nm_inode_objects(inode)->i_op = iops;
  nm_inode_objects(inode)->i_mapping = nm_inode_mapping(backing);
  *(const void**)((uintptr_t)inode + struct_offset.inode_file_ops) = fops;
  nm_set_inode_private(inode, private);
}

static int nm_validate_inode_offsets(const struct struct_offset* offsets) {
  if (offsets->inode_times_layout != NM_TIMESPEC && offsets->inode_times_layout != NM_SPLIT_TIMES)
    return -EOPNOTSUPP;
  if (offsets->inode_ops_size < 8 || offsets->inode_ops_size > 4096 || offsets->inode_ops_size % 8
      || offsets->super_ops_size < 8 || offsets->super_ops_size > 4096 || offsets->super_ops_size % 8)
    return -EINVAL;
  if (offsets->inode_superblock < 8 || offsets->inode_superblock % 8 || offsets->inode_private < 0
      || offsets->inode_private % 8 || offsets->inode_number < 0 || offsets->inode_number % 8 || offsets->inode_size < 0
      || offsets->inode_size % 8 || offsets->inode_nlink < 0 || offsets->inode_nlink % 4)
    return -EINVAL;
  const int fields[] = {offsets->inode_superblock - 8, offsets->inode_number, offsets->inode_nlink,
                        offsets->inode_size,           offsets->inode_blocks, offsets->inode_hash,
                        offsets->inode_file_ops,       offsets->inode_data,   offsets->inode_private};
  if (offsets->inode_data_size <= 0 || offsets->inode_data_size > 4096 || offsets->inode_data_size % 8)
    return -EINVAL;
  const int widths[] = {sizeof(struct nm_inode_ops_mapping),
                        8,
                        4,
                        offsets->inode_times_layout == NM_SPLIT_TIMES
                            ? offsetof(struct nm_inode_split_size_times, nanoseconds) + 3 * sizeof(u32)
                            : sizeof(struct nm_inode_size_times),
                        8,
                        16,
                        8,
                        offsets->inode_data_size,
                        8};
  for (unsigned int i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    if (fields[i] < sizeof(struct nm_inode_owner_prefix) || fields[i] % (i == 2 ? 4 : 8))
      return -EINVAL;
    for (unsigned int j = 0; j < i; j++)
      if (fields[i] < fields[j] + widths[j] && fields[j] < fields[i] + widths[i])
        return -EINVAL;
  }
  if (offsets->iop_getattr < 0 || offsets->iop_getattr % 8 || offsets->iop_getattr + 8 > offsets->inode_ops_size
      || offsets->sop_drop_inode < 0 || offsets->sop_drop_inode % 8
      || offsets->sop_drop_inode + 8 > offsets->super_ops_size || offsets->sop_evict_inode < 0
      || offsets->sop_evict_inode % 8 || offsets->sop_evict_inode + 8 > offsets->super_ops_size
      || offsets->sop_drop_inode == offsets->sop_evict_inode)
    return -EINVAL;
  if (offsets->getattr_callback_args < 0 || offsets->getattr_function_args < 0 || offsets->kstat_inode_first < 0
      || offsets->getattr_context_kind < 0)
    return -ENOENT;
  if ((offsets->getattr_callback_args != 3 && offsets->getattr_callback_args != 4
       && offsets->getattr_callback_args != 5)
      || (offsets->getattr_function_args != 2 && offsets->getattr_function_args != 4) || offsets->kstat_inode_first > 1)
    return -EOPNOTSUPP;
  if (offsets->getattr_context_kind > 2
      || (offsets->getattr_callback_args == 5) != (offsets->getattr_context_kind != 0))
    return -EOPNOTSUPP;
  return 0;
}

static int nm_validate_directory_offsets(const struct struct_offset* offsets) {
  if (offsets->dir_actor_abi < 0)
    return -ENOENT;
  if (offsets->dir_actor_abi > 1)
    return -EOPNOTSUPP;
  if (offsets->dentry_ops < sizeof(struct nm_dentry_head) || offsets->dentry_ops % 8
      || offsets->dentry_lock < sizeof(struct nm_dentry_head) || offsets->dentry_lock % 4
      || (offsets->dentry_lock < offsets->dentry_ops + sizeof(struct nm_dentry_ops_data)
          && offsets->dentry_ops < offsets->dentry_lock + sizeof(u32))
      || offsets->dentry_ops_size < sizeof(struct nm_dentry_control_ops) + 8 || offsets->dentry_ops_size > 4096
      || offsets->dentry_ops_size % 8 || offsets->inode_ops_size < sizeof(struct nm_inode_lookup_ops))
    return -EINVAL;
  const int slots[] = {offsets->fop_iterate, offsets->fop_iterate_shared};
  if (slots[0] < 0 && slots[1] < 0)
    return -ENOENT;
  for (unsigned int i = 0; i < 2; i++) {
    if (slots[i] < -1
        || (slots[i] >= 0
            && (slots[i] < nm_file_io_end(offsets) || slots[i] % 8 || slots[i] + 8 > offsets->file_ops_size)))
      return -EINVAL;
  }
  if (slots[0] >= 0 && slots[0] == slots[1])
    return -EINVAL;
  if (offsets->dop_release < sizeof(struct nm_dentry_control_ops) || offsets->dop_release % 8
      || offsets->dop_release + 8 > offsets->dentry_ops_size || offsets->dop_init < -1
      || (offsets->dop_init >= 0
          && (offsets->dop_init < sizeof(struct nm_dentry_control_ops) || offsets->dop_init % 8
              || offsets->dop_init + 8 > offsets->dentry_ops_size || offsets->dop_init == offsets->dop_release)))
    return -EINVAL;
  return 0;
}

static int nm_validate_file_offsets(const struct struct_offset* offsets) {
  if (offsets->file_layout != NM_FILE_COMMON && offsets->file_layout != NM_FILE_FIELDS)
    return -EOPNOTSUPP;
  if (offsets->fop_io_bias < 0 || offsets->fop_io_bias % 8 || nm_file_io_end(offsets) > offsets->file_ops_size)
    return -EINVAL;
  int file_ops = offsets->file_layout == NM_FILE_FIELDS
                     ? offsets->file_operations
                     : offsets->file_inode_ops + (int)offsetof(struct nm_file_inode_ops, f_op);
  int path = nm_file_path_offset(offsets);
  if (file_ops < 0 || file_ops % 8 || path < 0 || path % 8)
    return -EINVAL;
  if (offsets->file_inode_ops < 0 || offsets->file_mapping < 0 || offsets->file_inode_ops % 8
      || offsets->file_mapping % 8)
    return -EINVAL;
  const int fields[] = {offsets->inode_private, offsets->file_private, offsets->file_position, offsets->file_flags,
                        offsets->file_cred};
  for (unsigned int i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
    if (fields[i] < 0 || fields[i] % (i == 3 ? 4 : 8))
      return -EINVAL;
  const int file_fields[] = {offsets->file_private,
                             offsets->file_position,
                             offsets->file_flags,
                             offsets->file_cred,
                             offsets->file_inode_ops,
                             offsets->file_mapping,
                             file_ops,
                             path};
  const int widths[] = {8, 8, 4, 8, 8, 8, 8, sizeof(struct nm_path)};
  for (unsigned int i = 0; i < sizeof(file_fields) / sizeof(file_fields[0]); i++) {
    int width = widths[i];
    for (unsigned int j = 0; j < i; j++) {
      int other_width = widths[j];
      if (file_fields[i] < file_fields[j] + other_width && file_fields[j] < file_fields[i] + width)
        return -EINVAL;
    }
  }
  const int slots[] = {offsets->fop_open, offsets->fop_release, offsets->fop_mmap, offsets->fop_splice_read};
  for (unsigned int i = 0; i < sizeof(slots) / sizeof(slots[0]); i++) {
    if (slots[i] < 0 || slots[i] < nm_file_io_end(offsets) || slots[i] % 8 || slots[i] + 8 > offsets->file_ops_size)
      return -EINVAL;
    for (unsigned int j = 0; j < i; j++)
      if (slots[i] == slots[j])
        return -EINVAL;
  }
  return 0;
}

#ifdef CONFIG_KPM_BASELINES
// 静态偏移保持表值；新接入的 idmap 控制入口仍需验证原生函数 ABI。
#include "nm_btf.c"
#endif

#ifndef CONFIG_KPM_BASELINES
#include "nm_btf.c"

static enum nm_operation_anchor nm_operation_anchor;

#include "offsets/arm64.c"

#include "offsets/rules.c"

#include "offsets/file.c"

#include "offsets/objects.c"
#include "offsets/inode_storage.c"

#include "offsets/inode_callbacks.c"

#include "offsets/control.c"

#include "offsets/key_type.c"

#include "offsets/directory.c"

#include "offsets/permission.c"

#include "offsets/super.c"

static int calculate_function_directory_offsets(void) {
  int rc = calculate_function_mutex_offsets();
  if (rc)
    return rc;
  const uint32_t* iter = (const void*)kallsyms_lookup_name_by_suffix("iterate_dir");
  const uintptr_t* table = (const void*)kallsyms_lookup_name_by_suffix("simple_dir_operations");
  if (!iter || !table)
    return -ENOENT;
  int slot = nm_find_file_callback(table, struct_offset.file_ops_size, kallsyms_lookup_name_by_suffix("dcache_readdir"),
                                   kallsyms_lookup_name("_stext"), kallsyms_lookup_name("_etext"));
  if (slot < 0)
    return slot;
  rc = nm_check_directory_iteration(iter, slot);
  if (rc)
    return rc;
  int lock = struct_offset.dentry_ops - (int)offsetof(struct nm_dentry_lockref_ops, d_op);
  if (lock < (int)sizeof(struct nm_dentry_head) || lock % 4)
    return -EINVAL;
  struct_offset.dentry_lock = lock;
  nm_log_info("layout: directory lock=%d iterate/shared=%d/%d\n", lock, struct_offset.fop_iterate,
              struct_offset.fop_iterate_shared);
  return 0;
}

#include "offsets/operations.c"

#include "offsets/setattr.c"

#endif

#ifndef CONFIG_KPM_BASELINES
#include "nm_xattr_signature.c"
#include "nm_xattr_entry_signatures.c"
#endif

static int calculate_offsets(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_offsets(&unavailable);
  if (rc == -ENODATA && unavailable) {
    nm_log_info("layout: BTF unavailable; deriving object fields from function anchors\n");
    rc = calculate_function_offsets();
    if (rc)
      nm_log_error("layout: object field derivation failed (%d)\n", rc);
  }
  if (rc)
    return rc;
#endif
  return validate_offsets();
}

static int nm_prepare_rule_layout(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_rule_prefixes(&unavailable);
  if (rc == -ENODATA && unavailable) {
    nm_log_info("layout: BTF unavailable; deriving rule hash ABI from function anchor\n");
    rc = calculate_function_rule_layout();
  }
  if (rc)
    return rc;
#endif
  return struct_offset.name_hash_args == 2 || struct_offset.name_hash_args == 3 ? 0 : -EOPNOTSUPP;
}

static int nm_prepare_file_layout(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_file_offsets(&unavailable);
  if (rc == -ENODATA && unavailable) {
    nm_log_info("layout: BTF unavailable; deriving file fields from function anchors\n");
    rc = calculate_file_entry_offsets();
    if (!rc)
      rc = calculate_file_callback_offsets();
    if (rc)
      nm_log_error("layout: file field derivation failed (%d)\n", rc);
  }
  if (rc)
    return rc;
#endif
  struct struct_offset offsets = struct_offset;
  return nm_validate_file_offsets(&offsets);
}

static int nm_prepare_inode_layout(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_inode_offsets(&unavailable);
  if (rc == -ENODATA && unavailable) {
    nm_log_info("layout: BTF unavailable; deriving inode storage from function anchors\n");
    rc = calculate_function_inode_offsets();
    if (!rc)
      rc = calculate_function_inode_callbacks();
    if (!rc)
      rc = calculate_function_super_callbacks();
    if (rc)
      nm_log_error("layout: inode field derivation failed (%d)\n", rc);
  }
  if (rc)
    return rc;
#endif
  struct struct_offset offsets = struct_offset;
  return nm_validate_inode_offsets(&offsets);
}

static int nm_prepare_directory_layout(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_directory_offsets(&unavailable);
  if (rc == -ENODATA && unavailable) {
    nm_log_info("layout: BTF unavailable; deriving directory object fields from function anchors\n");
    rc = calculate_function_directory_offsets();
    if (!rc)
      rc = calculate_function_directory_callbacks();
    if (rc)
      nm_log_error("layout: directory field derivation failed (%d)\n", rc);
  }
  if (rc)
    return rc;
#endif
  struct struct_offset offsets = struct_offset;
  return nm_validate_directory_offsets(&offsets);
}

static int nm_prepare_control_layout(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_control_layout(&unavailable);
  if (rc == -ENODATA && unavailable) {
    nm_log_info("layout: BTF unavailable; deriving control object fields from function anchors\n");
    rc = calculate_function_control_offsets();
    if (!rc)
      rc = calculate_function_key_callbacks();
    if (!rc && nm_owned_operation_fallback) {
      rc = calculate_function_key_type_size();
      // 保留既有自建容量契约；新增推导尚未覆盖的入口不改变其它目标的加载行为。
      // 已识别的跨锚点冲突或非法范围不能以容量掩盖。
      if (rc == -ENOENT || rc == -EOPNOTSUPP) {
        if (nm_owned_operation_size(NM_KEY_TYPE) == -E2BIG)
          return -E2BIG;
        nm_log_info("layout: key_type tail not covered (%d); retaining owned zero-table capacity\n", rc);
        rc = 0;
      }
    }
    if (rc)
      nm_log_error("layout: control field derivation failed (%d)\n", rc);
  }
  if (rc)
    return rc;
#endif
  return nm_validate_control_layout();
}

static int nm_prepare_permission_abi(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_backing_inode_abi(&unavailable);
  if (rc == -ENODATA && unavailable) {
    nm_log_info("layout: BTF unavailable; deriving inode permission ABI from function anchors\n");
    rc = calculate_function_permission_abi();
    if (rc)
      nm_log_error("layout: permission ABI derivation failed (%d)\n", rc);
  }
  if (rc)
    return rc;
#endif
  return struct_offset.permission_abi >= 0 && struct_offset.permission_abi <= 3 ? 0 : -EOPNOTSUPP;
}

// 两目标声明中的iget5_locked及test/set、unlock_new_inode、set_nlink、llseek原型一致。
// fillattr确有变化，继续要求前段取得的准确ABI；file/path复用已核对的连续片段。
static int nm_prepare_virtual_directory_abi(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_virtual_directory_abi(&unavailable);
  if (rc != -ENODATA || !unavailable)
    return rc;
  if (struct_offset.fillattr_abi != 2 || struct_offset.getattr_context_kind != 0)
    return -EOPNOTSUPP;
  int path = nm_file_path_offset((const void*)&struct_offset);
  if (path < 0 || path % 8)
    return -EINVAL;
  nm_log_info("layout: BTF unavailable; using common virtual-directory native prototypes\n");
#endif
  return 0;
}

// d_hash_and_lookup／shrink_dcache_parent在两目标使用相同的公共原型。
static int nm_prepare_topology_abi(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_topology_abi(&unavailable);
  if (rc != -ENODATA || !unavailable)
    return rc;
  nm_log_info("layout: BTF unavailable; using common topology native prototypes\n");
#endif
  return 0;
}

// vfs_path_lookup的五参声明及实现一致；实际原生绑定仍检查符号存在。
static int nm_prepare_backing_directory_abi(void) {
#ifndef CONFIG_KPM_BASELINES
  bool unavailable;
  int rc = calculate_btf_backing_directory_abi(&unavailable);
  if (rc != -ENODATA || !unavailable)
    return rc;
  nm_log_info("layout: BTF unavailable; using common backing-path native prototype\n");
#endif
  return 0;
}

// kvfree首14条中的内联is_vmalloc_addr；只接受保留x0并分派到原生vfree/kfree的形态。
// 两种偏移模式共用；地址范围来自运行内核，不进入静态结构体偏移表。
static int nm_find_vmalloc_range(const uint32_t* src, uintptr_t vfree, uintptr_t kfree, uintptr_t range[2]) {
  if (!src || !vfree || !kfree)
    return -ENOENT;
  // SCS保存LR，建立栈帧；三条均保持入口地址x0。
  if (src[0] != 0xf800865eU || src[1] != 0xa9bf7bfdU || src[2] != 0x910003fdU)
    return -EOPNOTSUPP;
  uintptr_t bounds[2];
  for (unsigned int i = 0; i < 2; i++) {
    unsigned int at = i ? 7 : 3;
    uint32_t first = src[at], patch = src[at + 1], compare = src[at + 2], branch = src[at + 3];
    uint64_t value;
    if (inst_is_orr_imm(first) && inst_get_orr_imm_sf(first) && inst_get_orr_imm_rn(first) == 31
        && inst_get_orr_imm_rd(first) == 8) {
      unsigned int encoded = (inst_get_orr_imm_n(first) << 6) | (~inst_get_orr_imm_imms(first) & 63);
      if (!encoded)
        return -EOPNOTSUPP;
      unsigned int levels = (1U << (31 - __builtin_clz(encoded))) - 1;
      if ((inst_get_orr_imm_imms(first) & levels) == levels)
        return -EOPNOTSUPP;
      value = inst_get_orr_imm_imm(first);
    } else if (inst_is_movn_imm(first) && inst_get_movn_imm_sf(first) && inst_get_movn_imm_rd(first) == 8)
      value = ~((uint64_t)inst_get_movn_imm_imm16(first) << (16 * inst_get_movn_imm_hw(first)));
    else
      return -EOPNOTSUPP;
    if (!inst_is_movk_imm(patch) || !inst_get_movk_imm_sf(patch) || inst_get_movk_imm_rd(patch) != 8
        || !inst_is_subs_reg(compare) || !inst_get_subs_reg_sf(compare) || inst_get_subs_reg_rd(compare) != 31
        || inst_get_subs_reg_rn(compare) != 0 || inst_get_subs_reg_rm(compare) != 8 || inst_get_subs_reg_shift(compare)
        || inst_get_subs_reg_imm6(compare) || !inst_is_b_cond(branch) || inst_get_b_cond_cond(branch) != (i ? 8 : 3)
        || inst_get_b_cond_label(branch) != (13 - (int)(at + 3)) * 4)
      return -EOPNOTSUPP;
    unsigned int shift = 16 * inst_get_movk_imm_hw(patch);
    bounds[i] = (value & ~(0xffffULL << shift)) | ((uint64_t)inst_get_movk_imm_imm16(patch) << shift);
  }
  if (!inst_is_bl(src[11]) || (uintptr_t)&src[11] + inst_get_bl_label(src[11]) != vfree || !inst_is_b(src[12])
      || inst_get_b_label(src[12]) != 8 || !inst_is_bl(src[13])
      || (uintptr_t)&src[13] + inst_get_bl_label(src[13]) != kfree || bounds[0] > bounds[1]
      || (bounds[0] >> 48) != 0xffff || (bounds[1] >> 48) != 0xffff)
    return -EOPNOTSUPP;
  range[0] = bounds[0];
  range[1] = bounds[1];
  return 0;
}
