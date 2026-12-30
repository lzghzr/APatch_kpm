#!/usr/bin/env python3
"""AUD-NM241-01: compare the regular-file VFS size expression against the source.

Host only. Run the real open/release, seek and size accessors against two model
inodes. The dispatch expression is from the XQ-DQ72 5.15.189 Image, not a call
to the host's ioctl. Exit 1 on any discrepancy, even when post-seek checks pass.
"""
import argparse
import json
from pathlib import Path

from test_nomount_v230 import compile_run, function

PRE = r'''
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
typedef uint16_t u16;
typedef uint32_t u32;
#define kfunc(x) host_##x
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define PTR_ERR(p) ((long)(p))
#define NM_FLAG_VIRTUAL_DIR 2
struct nm_path { void *mnt, *dentry; };
struct nm_inode_info { struct nm_path r_path; u16 flags; };
struct nm_inode_owner_prefix { u16 i_mode; };
struct inode { struct nm_inode_owner_prefix owner; int64_t size; struct nm_inode_info *info; };
struct nm_file_inode_ops { struct inode *f_inode; const void *f_op; };
struct file { struct nm_file_inode_ops ops; int64_t pos; void *data, *cred; u32 flags; };
static const struct {
  int inode_size, inode_private, file_inode_ops, file_position, file_private, file_cred, file_flags;
} struct_offset = {
  offsetof(struct inode, size), offsetof(struct inode, info), offsetof(struct file, ops),
  offsetof(struct file, pos), offsetof(struct file, data), offsetof(struct file, cred), offsetof(struct file, flags)
};
static struct nm_inode_info info = {.r_path = {(void*)1, (void*)2}};
static struct inode view = {{0100644}, 1024, &info}, source = {{0100644}, 1024};
static struct file backing[2];
static int (*nm_backing_open_permission)(const struct nm_path*);
static int (*nm_backing_write_open_permission)(const struct nm_path*, int);
static struct file *host_nm_dentry_open(const struct nm_path *path, int flags, const void *cred) {
  assert(path == &info.r_path && !flags);
  struct file *b = (void*)cred;
  assert(!b->ops.f_inode);
  *b = (struct file){.ops.f_inode = &source};
  return b;
}
static void host_nm_fput(struct file *b) {
  assert(b->ops.f_inode == &source);
  b->ops.f_inode = NULL;
}
'''

# Stop one real seek between the source load and destination update. Keep
# the pause local to this fixture, outside the production code and Oracle.
GATE = r'''
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int phase;
static _Thread_local bool wait_after_read;
static int64_t sample(const void *inode) {
  int64_t n = nm_inode_size(inode);
  if (inode == &source && wait_after_read) {
    wait_after_read = false;
    assert(!pthread_mutex_lock(&lock));
    phase = 1;
    assert(!pthread_cond_signal(&cv));
    while (phase != 2) assert(!pthread_cond_wait(&cv, &lock));
    assert(!pthread_mutex_unlock(&lock));
  }
  return n;
}
static int64_t host_nm_vfs_llseek(struct file *f, int64_t off, int whence) {
  assert(f->ops.f_inode == &source && (whence == SEEK_SET || whence == SEEK_END));
  int64_t pos = (whence == SEEK_END ? nm_inode_size(&source) : 0) + off;
  if (pos < 0) return -EINVAL;
  return f->pos = pos;
}
#define nm_inode_size sample
'''

TEST = r'''
static struct file opened(unsigned index) {
  struct file f = {.ops.f_inode = &view, .cred = &backing[index]};
  assert(!nm_open(&view, &f) && f.data == &backing[index]);
  return f;
}
static void close_view(struct file *f) {
  assert(!nm_release(&view, f) && !f->data);
}
static void resize(int64_t size) { __atomic_store_n(&source.size, size, __ATOMIC_RELAXED); }

// 5.15.189 regular-file branch: the low 32 bits of size minus the caller's
// position. The source comparison uses an independent FD at the same offset.
static int32_t available(struct file *f) {
  return (int32_t)((uint32_t)nm_inode_size(nm_file_inode(f)) - (uint32_t)*nm_file_position(f));
}
static void observe(const char *label, struct file *f, int64_t pos, int32_t expected) {
  struct file control = {.ops.f_inode = &source, .pos = pos};
  struct file *b = f->data;
  int64_t before = b->pos;
  int32_t v = available(f), r = available(&control);
  assert(r == expected && f->pos == pos && control.pos == pos && b->pos == before);
  printf("%s %lld %d %d\n", label, (long long)pos, v, r);
}
static void sequence(void) {
  resize(256);
  struct file f = opened(0);
  resize(640);
  observe("grow_first", &f, 0, 640);
  assert(nm_llseek(&f, 0, SEEK_END) == 640);
  observe("grow_end", &f, 640, 0);
  assert(nm_llseek(&f, 0, SEEK_SET) == 0);
  observe("grow_post", &f, 0, 640);
  assert(nm_llseek(&f, 256, SEEK_SET) == 256);
  observe("grow_middle", &f, 256, 384);
  close_view(&f);

  resize(1024);
  f = opened(0);
  assert(nm_llseek(&f, 100, SEEK_SET) == 100);
  resize(256);
  observe("shrink_first", &f, 100, 156);
  assert(nm_llseek(&f, 0, SEEK_END) == 256);
  observe("shrink_end", &f, 256, 0);
  assert(nm_llseek(&f, 100, SEEK_SET) == 100);
  observe("shrink_post", &f, 100, 156);
  assert(nm_llseek(&f, 500, SEEK_SET) == 500);
  observe("shrink_past_eof", &f, 500, -244);
  close_view(&f);
}

static void clean_start(int64_t initial, int64_t changed, int64_t pos, const char *name) {
  // A newly materialized inode starts at the correct size. No preceding
  // operation on this FD is needed to obtain that initial state.
  resize(initial);
  view.size = initial;
  struct file f = opened(0);
  if (pos) assert(nm_llseek(&f, pos, SEEK_SET) == pos);
  resize(changed);
  observe(name, &f, pos, (int32_t)(changed - pos));
  close_view(&f);
}

static void *other_seek(void *arg) {
  wait_after_read = true;
  assert(nm_llseek(arg, 0, SEEK_END) == 640);
  return NULL;
}

static void shared_cache(bool interleave) {
  // Counterfactual: even if B refreshes the shared size just before the
  // generic read, A can finish an earlier SEEK_END in the intervening gap.
  resize(640);
  view.size = 640;
  struct file a = opened(0), b = opened(1);
  assert(nm_llseek(&b, 100, SEEK_SET) == 100);
  pthread_t t;
  if (interleave) {
    assert(!pthread_mutex_lock(&lock));
    assert(!pthread_create(&t, NULL, other_seek, &a));
    while (phase != 1) assert(!pthread_cond_wait(&cv, &lock));
  }
  resize(256);
  nm_refresh_inode_size(&view, &source);
  assert(nm_inode_size(&view) == 256 && b.pos == 100);
  if (interleave) {
    phase = 2;
    assert(!pthread_cond_signal(&cv));
    assert(!pthread_mutex_unlock(&lock));
    assert(!pthread_join(t, NULL));
  }
  observe(interleave ? "refresh_interleaved" : "refresh_quiet", &b, 100, 156);
  assert(a.pos == (interleave ? 640 : 0) && b.pos == 100);
  close_view(&a);
  close_view(&b);
}
int main(void) {
  alarm(10);
  sequence();
  clean_start(256, 640, 0, "grow_clean_start");
  clean_start(1024, 256, 100, "shrink_clean_start");
  shared_cache(false);
  shared_cache(true);
  return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    out = parser.parse_args().output
    out.mkdir(parents=True, exist_ok=False)
    accessors = ('nm_inode_size', 'nm_inode_mode', 'nm_inode_private', 'nm_file_private',
                 'nm_set_file_private', 'nm_file_position', 'nm_file_cred', 'nm_file_flags', 'nm_file_inode')
    code = PRE + ''.join(function('nomount/nm_offsets.c', name) for name in accessors)
    code += GATE + function('nomount/nm_offsets.c', 'nm_refresh_inode_size') + '#undef nm_inode_size\n'
    code += ''.join(function('nomount/nm_file.c', name)
                    for name in ('nm_refresh_file_size', 'nm_open', 'nm_llseek', 'nm_release'))
    compile_run(code + TEST, out / 'probe')
    rows = []
    for line in (out / 'probe.run.log').read_text().splitlines():
        label, pos, outer, source = line.split()
        rows.append(dict(case=label, position=int(pos), view=int(outer), source=int(source), equal=outer == source))
    if len(rows) != 12 or len({row['case'] for row in rows}) != len(rows):
        raise RuntimeError('Incomplete probe output')
    mismatches = [row['case'] for row in rows if not row['equal']]
    receipt = {'scope': 'host VFS model; refresh_* tests a hypothesis, not a device observation',
               'position_checks': 'passed', 'mismatches': mismatches, 'cases': rows}
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return int(bool(mismatches))


if __name__ == '__main__':
    raise SystemExit(main())
