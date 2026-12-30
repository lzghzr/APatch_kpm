#!/usr/bin/env python3
"""Run the KPM seek callback and layout accessors with a controllable VFS return."""
from pathlib import Path
from tempfile import TemporaryDirectory

from test_nomount_v230 import compile_run, function

PRE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
typedef uint16_t u16;
#define kfunc(x) kf_##x
struct nm_inode_owner_prefix { u16 i_mode; };
struct inode { struct nm_inode_owner_prefix owner; int64_t size, time; };
struct nm_file_inode_ops { struct inode *f_inode; const void *f_op; };
struct file { struct nm_file_inode_ops ops; struct file *backing; int64_t pos; };
static const struct { int inode_size, file_inode_ops, file_private, file_position; } struct_offset={
    offsetof(struct inode,size), offsetof(struct file,ops), offsetof(struct file,backing), offsetof(struct file,pos)
};
static struct inode view={{0100644},11,111}, source={{0100600},22,222};
static struct file real={{&source},NULL,123}, outer={{&view},&real,7};
static int64_t result, new_position;
static int calls;
static int64_t kf_nm_vfs_llseek(struct file *file,int64_t offset,int whence) {
    assert(file==&real && file->pos==outer.pos && offset==-3);
    calls++;
    file->pos=new_position;  // Fault injection: even a failed call may dirty the private position.
    return result;
}
'''
TEST = r'''
static void seek_to(int whence,int64_t pos,int64_t expected_size) {
    int64_t before=outer.pos;
    int n=calls;
    result=pos; new_position=pos<0 ? 555 : pos;
    assert(nm_llseek(&outer,-3,whence)==pos && calls==n+1);
    assert(outer.pos==(pos<0 ? before : new_position));
    assert(view.size==expected_size && view.time==111 && source.time==222);
}
int main(void) {
    seek_to(0,1,11); seek_to(1,2,11);
    seek_to(2,-EINVAL,11);
    source.size=(1LL<<34)+33;
    seek_to(2,source.size-3,source.size);
    assert(view.size-outer.pos==3);
    source.size=12;
    seek_to(3,-ENXIO,(1LL<<34)+33);
    seek_to(3,5,12);
    assert(view.size-outer.pos==7);
    source.size=37;
    seek_to(4,8,37);
    source.size=0;
    seek_to(2,0,0);
    source.size=4096;
    view.owner.i_mode=0040755; source.owner.i_mode=0040755;
    seek_to(2,24,0);
    view.owner.i_mode=0100600;
    seek_to(4,42,0);
    outer.backing=NULL;
    assert(nm_llseek(&outer,-3,2)==-EINVAL && outer.pos==42 && calls==10);
    puts("PASS seek: growth, shrink, sparse positions, zero, SET/CUR, failure, directories, missing backing");
}
'''

if __name__ == '__main__':
    code = PRE
    for name in ('nm_inode_size', 'nm_refresh_inode_size', 'nm_inode_mode', 'nm_file_inode',
                 'nm_file_position', 'nm_file_private'):
        code += function('nomount/nm_offsets.c', name)
    code += function('nomount/nm_file.c', 'nm_refresh_file_size')
    code += function('nomount/nm_file.c', 'nm_llseek')
    with TemporaryDirectory(prefix='nm-seek-') as work:
        compile_run(code + TEST, Path(work) / 'seek')
