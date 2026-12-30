#!/usr/bin/env python3
"""AUD-NM241-01 A: run production file callbacks against a synchronous backing model."""
import argparse
from pathlib import Path

from probe_nomount_fionread import GATE, TEST
from test_nomount_v230 import ROOT, compile_run, function, function_source

PRE = r'''
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define kfunc(x) host_##x
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define PTR_ERR(p) ((long)(p))
struct rcu_head { void *next, *func; };
'''

HOST = r'''
struct inode {
  struct nm_inode_owner_prefix owner;
  union { struct nm_inode_size_times times; struct nm_inode_split_size_times split; };
  struct nm_inode_info *info;
};
struct file { struct nm_file_inode_ops ops; int64_t pos; void *data, *cred; u32 flags; };
struct iov_iter { long count, result; };
static struct nm_inode_info info = {.r_path = {(void*)1, (void*)2}};
static struct inode view = {.owner.i_mode = 0100644, .info = &info}, source = {.owner.i_mode = 0100644};
static struct file backing[2];
static int open_error;
static int (*nm_backing_open_permission)(const struct nm_path*);
static int allow_write(const struct nm_path *p, int flags) {
  assert(p == &info.r_path && flags == 2);
  return 0;
}
static int (*nm_backing_write_open_permission)(const struct nm_path*, int) = allow_write;
static long write_source(struct kiocb *request, struct iov_iter *it) {
  struct nm_kiocb_head *k = (void*)request;
  assert(k->ki_filp->ops.f_inode == &source && it->result <= it->count);
  if (it->result > 0) {
    k->ki_pos += it->result;
    it->count -= it->result;
    if (k->ki_pos > source.times.i_size) source.times.i_size = k->ki_pos;
  }
  return it->result;
}
static const struct nm_file_io_ops ops = {.write_iter = write_source};
static struct file *host_nm_dentry_open(const struct nm_path *p, int flags, const void *cred) {
  assert(p == &info.r_path && flags == 2);
  if (open_error) return (void*)(intptr_t)open_error;
  struct file *b = (void*)cred;
  assert(!b->ops.f_inode);
  *b = (struct file){.ops = {&source, &ops}};
  return b;
}
static void host_nm_fput(struct file *b) {
  assert(b->ops.f_inode == &source);
  b->ops.f_inode = NULL;
}
'''

CASES = r'''
static struct file open_view(unsigned index) {
  struct file f = {.ops.f_inode = &view, .cred = &backing[index], .flags = 2};
  assert(!nm_open(&view, &f) && f.data == &backing[index]);
  return f;
}
// Model a positional write: internal ki_pos changes, caller f_pos does not.
static void write_at(struct file *f, int64_t off, long count, long result) {
  struct nm_kiocb_head q = {.ki_filp = f, .ki_pos = off};
  struct iov_iter it = {count, result};
  long advanced = result > 0 ? result : 0;
  assert(nm_write_iter((void*)&q, &it) == result);
  assert(q.ki_filp == f && q.ki_pos == off + advanced && it.count == count - advanced);
}
static int failures;
static void check(const char *name, struct file *f, int64_t pos, int64_t size) {
  struct file control = {.ops.f_inode = &source, .pos = pos};
  struct file *b = f->data;
  int64_t before = b->pos;
  int32_t v = available(f), r = available(&control);
  assert(nm_inode_size(&source) == size && r == (int32_t)(size - pos));
  assert(f->pos == pos && control.pos == pos && b->pos == before);
  bool ok = v == r && nm_inode_size(&view) == size;
  printf("%s %s pos=%lld virtual=%d source=%d\n", ok ? "PASS" : "FAIL", name, (long long)pos, v, r);
  failures += !ok;
}
struct paused { struct file *file; bool write; };
static void *pause_refresh(void *arg) {
  struct paused *op = arg;
  wait_after_read = true;
  if (op->write)
    write_at(op->file, 256, 384, 384);
  else
    assert(nm_llseek(op->file, 0, SEEK_END) == 640);
  return NULL;
}
static void overlap(bool write_first, bool truncate_back) {
  source.times.i_size = write_first ? 256 : 640;
  struct file a = open_view(0), b = open_view(1);
  assert(nm_llseek(&b, 100, SEEK_SET) == 100);
  pthread_t t;
  struct paused op = {&a, write_first};
  assert(!pthread_mutex_lock(&lock));
  phase = 0;
  assert(!pthread_create(&t, NULL, pause_refresh, &op));
  while (phase != 1) assert(!pthread_cond_wait(&cv, &lock));
  // A has sampled 640. B either extends the file or returns the size to
  // its original value via the same copy helper as successful setattr.
  if (truncate_back) {
    source.times.i_size = 256;
    nm_copy_inode_size_times(&view, &source);
  } else {
    write_at(&b, 640, 384, 384);
  }
  phase = 2;
  assert(!pthread_cond_signal(&cv));
  assert(!pthread_mutex_unlock(&lock));
  assert(!pthread_join(t, NULL));
  assert(a.pos == (write_first ? 0 : 640));
  const char *name = !write_first ? "seek-vs-write" : truncate_back ? "write-vs-truncate" : "write-vs-write";
  check(name, &b, 100, truncate_back ? 256 : 1024);
  close_view(&a);
  close_view(&b);
}
static void layout(int kind) {
  struct_offset.inode_times_layout = kind;
  struct inode a = {0}, b = {0};
  memset(&a.times, 0x55, sizeof(a.times));
  memset(&b.times, 0x33, sizeof(b.times));
  b.times.i_size = (1LL << 34) + 7;
  nm_copy_inode_size_times(&a, &b);
  size_t used = kind == NM_SPLIT_TIMES ? offsetof(struct nm_inode_split_size_times, nanoseconds)
                                         + sizeof(a.split.nanoseconds) : sizeof(a.times);
  assert(!memcmp(&a.times, &b.times, used) && nm_inode_size_times_equal(&a, &b));
  for (size_t i = used; i < sizeof(a.times); i++)
    assert(((unsigned char*)&a.times)[i] == 0x55);
  for (size_t i = 0; i < used; i++) {
    ((unsigned char*)&a.times)[i] ^= 1;
    assert(!nm_inode_size_times_equal(&a, &b));
    ((unsigned char*)&a.times)[i] ^= 1;
  }
  printf("PASS layout=%d checked=%zu bytes\n", kind, used);
}
int main(void) {
  alarm(10);
  struct_offset = (struct struct_offset){
    .file_inode_ops = offsetof(struct file, ops), .file_position = offsetof(struct file, pos),
    .file_private = offsetof(struct file, data), .file_cred = offsetof(struct file, cred),
    .file_flags = offsetof(struct file, flags), .inode_size = offsetof(struct inode, times),
    .inode_private = offsetof(struct inode, info)
  };
  view.times.i_size = 1024;
  source.times.i_size = 256;
  view.times.i_mtime.seconds = 111;
  source.times.i_mtime.seconds = 222;
  struct file f = open_view(0);
  check("open-cached", &f, 0, 256);
  close_view(&f);
  source.times.i_size = 1024;
  f = open_view(0);
  check("reopen-grown", &f, 0, 1024);
  assert(nm_llseek(&f, 100, SEEK_SET) == 100);
  write_at(&f, 1024, 64, 64);
  check("self-extend", &f, 100, 1088);
  write_at(&f, 2048, 64, 3);
  check("sparse-short", &f, 100, 2051);
  write_at(&f, 0, 2, 2);
  check("overwrite", &f, 100, 2051);
  assert(view.times.i_mtime.seconds == 111 && source.times.i_mtime.seconds == 222);
  source.times.i_size = 300;
  int64_t saved = view.times.i_size;
  write_at(&f, 0, 0, 0);
  assert(view.times.i_size == saved);
  write_at(&f, 1, 8, -EIO);
  assert(view.times.i_size == saved);
  assert(nm_llseek(&f, 0, SEEK_END) == 300);
  check("post-seek", &f, 300, 300);
  close_view(&f);
  source.times.i_size = 0;
  open_error = -EACCES;
  assert(nm_open(&view, &f) == -EACCES && !f.data && view.times.i_size == 300);
  open_error = 0;
  f = open_view(0);
  check("reopen-empty", &f, 0, 0);
  close_view(&f);
  if (failures) return 1;
  overlap(false, false);
  overlap(true, false);
  overlap(true, true);
  // Only regular file pairs may change the view size, on either path.
  for (int i = 0; i < 2; i++) {
    struct inode *dir = i ? &view : &source;
    dir->owner.i_mode = 0040755;
    view.times.i_size = 19;
    f = open_view(0);
    assert(view.times.i_size == 19);
    write_at(&f, 2048, 8, 8);
    assert(view.times.i_size == 19);
    close_view(&f);
    dir->owner.i_mode = 0100644;
  }
  layout(NM_TIMESPEC);
  layout(NM_SPLIT_TIMES);
  return failures != 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    out = parser.parse_args().output
    out.mkdir(parents=True, exist_ok=False)
    module = ROOT / 'nomount'
    code = PRE + (module / 'nm_structs.h').read_text()
    code += (module / 'nm_rules.h').read_text().replace('#include "nm_structs.h"', '')
    offsets = (module / 'nm_offsets.c').read_text()
    code += offsets[:offsets.index('volatile struct struct_offset')] + 'static struct struct_offset struct_offset;\n'
    code += HOST
    for name in ('nm_inode_size', 'nm_inode_mode', 'nm_inode_private', 'nm_file_private',
                 'nm_set_file_private', 'nm_file_position', 'nm_file_cred', 'nm_file_flags', 'nm_file_inode',
                 'nm_file_ops', 'nm_file_io_start', 'nm_file_io', 'nm_copy_inode_size_times',
                 'nm_inode_size_times_equal'):
        code += function('nomount/nm_offsets.c', name)
    code += GATE + function('nomount/nm_offsets.c', 'nm_refresh_inode_size') + '#undef nm_inode_size\n'
    callbacks = (module / 'nm_file.c').read_text()
    start = function_source(callbacks, 'nm_prepare_file_functions')
    code += callbacks.split(start, 1)[1].split('static int nm_mmap(', 1)[0]
    code += function_source(TEST, 'close_view') + '\n' + function_source(TEST, 'available')
    compile_run(code + CASES, out / 'file-size')


if __name__ == '__main__':
    main()
