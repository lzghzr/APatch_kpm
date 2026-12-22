#!/usr/bin/env python3
"""直接规则：真实宿主链接 + 生产规则、lookup、枚举、物化及两种链接 ABI；VFS/LSM 为夹具。"""
import argparse
from pathlib import Path
import subprocess
import sys

from test_nomount_v230 import ROOT, compile_run, function


NATIVE = r'''
#include <sys/stat.h>
#include <unistd.h>
struct inode {struct nm_inode_owner_prefix owner;const void*ops;struct nm_inode_info*info;u64 number;};
struct dentry {struct nm_dentry_head head;};
struct delayed_call {bool pending;};
struct nm_security_context {u32 secid;};
struct nm_directory_proxy {const void*original_inode_ops;};
static struct nm_directory_node node;
static struct inode backing, parent, outer;
static struct dentry real={.head.d_inode=&backing};
static struct nm_inode_android_link_prefix modern;
static struct nm_inode_follow_prefix legacy;
static int link_ops,file_ops,reads,puts_done,denied,seen;
static u64 expected_number;
static const char *source;
static char text[256];

static int lookup_path(const char*path,unsigned flags,struct nm_path*result) {
  assert(!depth&&!strcmp(path,source));
  struct stat st;
  if(flags){assert(flags==1);if(stat(path,&st))return -errno;}
  else if(lstat(path,&st))return -errno;
  backing.owner.i_mode=st.st_mode;
  *result=(struct nm_path){.mnt=(void*)123,.dentry=&real};path_refs++;return 0;
}
static const char*read_text(struct dentry*d){
  assert(d==&real&&path_refs&&!depth);
  ssize_t n=readlink(source,text,sizeof(text)-1);assert(n>0);text[n]=0;reads++;return text;
}
static int security(struct dentry*d){assert(d==&real);return denied;}
static const char*get(struct dentry*d,struct inode*i,struct delayed_call*done){
  assert(i==&backing);done->pending=true;return read_text(d);
}
static const char*vfs_get(struct dentry*d,struct delayed_call*done){
  if(security(d))return ERR_PTR(denied);
  return modern.link.get_link(d,d->head.d_inode,done);
}
static const char*follow(struct dentry*d,void**cookie){*cookie=&real;return read_text(d);}
static void put(struct inode*i,void*cookie){assert(i==&backing&&cookie==&real&&path_refs);puts_done++;}
static int generic(struct dentry*d,char*b,int n){abort();}
static const void*nm_inode_ops(struct inode*i){return i->ops;}
static void*nm_inode_private(struct inode*i){return i->info;}
static void nm_set_inode_private(struct inode*i,void*p){i->info=p;}
static struct super_block*nm_inode_superblock(struct inode*i){assert(i==&parent);return (void*)1;}
static int nm_check_inode_allocation(struct super_block*s){return 0;}
static void*nm_super_ops(struct super_block*s){return s;}
static void*nm_super_proxy(void*s){return s;}
static int nm_get_security_context(struct inode*i,struct nm_security_context*c){c->secid=7;return 0;}
static void nm_release_security_context(struct nm_security_context*c){}
static int nm_initialize_inode_security(struct inode*i,struct nm_security_context*c){return 0;}
static struct inode*kf_nm_new_inode(struct super_block*s){
  assert(!outer.info);outer=(struct inode){0};outer.owner.i_opflags=4;return &outer;
}
static void nm_copy_backing_inode_attributes(struct inode*i,struct inode*b,u64 n){
  i->owner.i_mode=b->owner.i_mode;i->number=n;
}
static void nm_publish_inode_ops(struct inode*i,void*ops,void*fops){assert(!fops);i->ops=ops;}
static void nm_initialize_file_inode(struct inode*i,struct inode*b,u64 n,void*info,void*ops,void*fops){abort();}
static struct dentry*kf_nm_d_splice_alias(struct inode*i,struct dentry*d){d->head.d_inode=i;return NULL;}
static void kf_nm_iput(struct inode*i){abort();}
static u32 nm_current_fsuid(void){return 1000;}
static struct nm_directory_proxy*nm_directory_proxy(const void*p){return NULL;}
static struct nm_directory_node*nm_inode_directory_node(struct inode*i){assert(i==&parent);return &node;}
static int nm_wrap_dentry(struct dentry*d,bool managed){assert(managed);return 0;}
static void kf_nm_d_drop(struct dentry*d){abort();}
static void kf_nm_dput(struct dentry*d){abort();}
// 测试直接身份，不虚构本机的 ARM64 跳板。
static bool inst_is_bti_c(u32 x){abort();}
static bool inst_is_b(u32 x){abort();}
static int inst_get_b_label(u32 x){abort();}
'''

CASES = r'''
static int emit(struct nm_dir_context*c,const char*n,int size,int64_t off,u64 number,unsigned type){
  assert(!depth&&size==4&&!memcmp(n,"view",4)&&type==10&&number==expected_number);seen++;return 0;
}
static bool emit_bool(struct nm_dir_context*c,const char*n,int size,int64_t off,u64 number,unsigned type){
  return !emit(c,n,size,off,number,type);
}
static void run(const char*expected){
  struct nomount_rule*r=nm_alloc_rule(source,strlen(source),NM_FLAG_IS_DIR,1000);
  assert(!IS_ERR(r)&&!r->flags&&nm_rule_is_symlink(r)&&path_refs==1);
  struct nomount_leaf*leaf=alloc_leaf("/view");
  expected_number=leaf->v_ino;
  struct nm_rule_updates updates={0};
  assert(!nm_set_leaf_rule(leaf,r,&updates)&&!nm_insert_child(&node.children,leaf));
  seen=0;
  for(int abi=0;abi<2;abi++){
    struct nm_dir_context ctx={0};struct_offset.dir_actor_abi=abi;
    if(abi)ctx.actor_bool=emit_bool;else ctx.actor=emit;
    assert(!nm_emit_children(&node,&ctx,1000,abi)&&seen==abi+1);
    ctx.pos=0;assert(!nm_emit_children(&node,&ctx,2000,abi)&&seen==abi+1);
  }
  struct dentry d={.head.d_name={.name="view",.len=4}};
  assert(!nm_directory_lookup(&parent,&d,0)&&d.head.d_inode==&outer);
  assert(outer.ops==&link_ops&&outer.number==expected_number&&!(outer.owner.i_opflags&4));
  assert((outer.owner.i_mode&0170000)==0120000&&path_refs==2);
  assert(!nm_remove_child(&node.children,leaf));release_leaf(leaf);flush_callbacks();
  assert(path_refs==1&&outer.info->initialized); // 撤销规则后 inode 仍独立保活。
  int before=reads,cleaned=puts_done;
  if(nm_legacy_links){
    void*cookie=NULL;
    assert(PTR_ERR(nm_symlink_follow_link(NULL,&cookie))==-ECHILD);
    denied=-EACCES;assert(PTR_ERR(nm_symlink_follow_link(&d,&cookie))==-EACCES&&!cookie);
    denied=0;assert(!strcmp(nm_symlink_follow_link(&d,&cookie),expected));
    nm_symlink_put_link(&outer,cookie);assert(puts_done==cleaned+1);
  }else{
    struct delayed_call done={0};
    assert(PTR_ERR(nm_symlink_get_link(NULL,&outer,&done))==-ECHILD);
    denied=-EACCES;assert(PTR_ERR(nm_symlink_get_link(&d,&outer,&done))==-EACCES&&!done.pending);
    denied=0;assert(!strcmp(nm_symlink_get_link(&d,&outer,&done),expected)&&done.pending);
    modern.link.get_link=NULL;assert(PTR_ERR(nm_symlink_get_link(&d,&outer,&done))==-EOPNOTSUPP);
    modern.link.get_link=get;
  }
  assert(reads==before+1);
  nm_put_inode_binding(outer.info);nm_free(outer.info);outer.info=NULL;
  assert(!path_refs&&allocated==released&&!depth);
}
int main(int argc,char**argv){
  assert(!rules_oracle_main()&&argc==7);
  kf_nm_kern_path=lookup_path;
  nm_inode_engine.symlink_ops=&link_ops;nm_inode_engine.inode_ops=&file_ops;nm_inode_engine.file_ops=&file_ops;
  nm_rule_inode_is_virtual=nm_is_virtual_inode;
  kf_nm_generic_readlink=generic;kf_nm_vfs_get_link=vfs_get;kf_nm_security_inode_readlink=security;
  source=argv[1];backing.ops=&modern;
  nm_link_source_read_slot=offsetof(struct nm_inode_android_link_prefix,readlink);
  modern.readlink=generic;modern.link.get_link=get;nm_plain_link_callbacks[0]=(uintptr_t)get;
  assert(PTR_ERR(nm_alloc_rule(source,strlen(source),0,0))==-EOPNOTSUPP&&!path_refs);
  nm_rule_symlink_supported=nm_plain_symlink_source;
  modern.link.get_link=NULL;
  assert(PTR_ERR(nm_alloc_rule(source,strlen(source),0,0))==-EOPNOTSUPP&&!path_refs);
  modern.link.get_link=get;modern.readlink=NULL;
  assert(PTR_ERR(nm_alloc_rule(source,strlen(source),0,0))==-EOPNOTSUPP&&!path_refs);
  modern.readlink=generic;backing.ops=&link_ops;
  assert(PTR_ERR(nm_alloc_rule(source,strlen(source),0,0))==-ELOOP&&!path_refs);
  backing.ops=&modern;
  assert(PTR_ERR(nm_alloc_rule(source,strlen(source),NM_FLAG_OPAQUE,0))==-ENOTDIR&&!path_refs);
  source=argv[4];struct nomount_rule*r=nm_alloc_rule(source,strlen(source),NM_FLAG_OPAQUE,0);
  assert(!IS_ERR(r)&&r->flags==(NM_FLAG_OPAQUE|NM_FLAG_IS_DIR)&&!nm_rule_is_symlink(r));nm_rule_put(r);
  const char*values[]={"sibling",argv[6],"missing","folder","loop"};
  for(int abi=0;abi<2;abi++){
    if(abi){
      nm_legacy_links=true;backing.ops=&legacy;
      nm_link_source_read_slot=offsetof(struct nm_inode_follow_prefix,readlink);
      nm_link_put_slot=offsetof(struct nm_inode_follow_prefix,put_link);
      legacy.readlink=generic;legacy.follow_link=follow;
      nm_follow_pairs[0]=(struct nm_follow_pair){(uintptr_t)follow,(uintptr_t)put};
      assert(PTR_ERR(nm_alloc_rule(source,strlen(source),0,0))==-EOPNOTSUPP&&!path_refs);
      legacy.put_link=put;
    }
    for(int j=0;j<5;j++){source=argv[j+1];run(values[j]);}
  }
  assert(reads==10&&puts_done==5);puts("PASS direct links: both ABIs, relative/absolute/dangling/directory/loop, OPAQUE, UID, DT_LNK, lookup, rejection and lifetime");
  return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--symbols', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    subprocess.run([sys.executable, '-B', str(ROOT / 'nomount/tools/test_rules.py'),
                    '--symbols', str(args.symbols), '--output', str(out / 'oracle')], check=True)
    source = (out / 'oracle/rules.c').read_text().replace('#include "nm_structs.h"', '')
    source = source.replace('int main(void) {', 'int rules_oracle_main(void) {')
    for name in ('nm_dir_emit', 'nm_operation_callback'):
        source += function('nomount/nm_offsets.c', name)
    source += (ROOT / 'nomount/nm_directory_nodes.c').read_text()
    inode = (ROOT / 'nomount/nm_inode.c').read_text()
    source += inode[:inode.index('// 调用者的规则引用')]
    source += inode[inode.index('static const char* kfunc_def(nm_vfs_get_link)'):inode.index('static int nm_prepare_inode_functions')]
    source += NATIVE
    for name in ('nm_bind_inode_path', 'nm_put_inode_binding', 'nm_is_file_inode', 'nm_is_directory_inode',
                 'nm_is_symlink_inode', 'nm_is_virtual_inode', 'nm_link_callback_matches', 'nm_follow_pair_index',
                 'nm_plain_symlink_source', 'nm_symlink_follow_link', 'nm_symlink_put_link', 'nm_symlink_get_link',
                 'nm_materialize_backed_inode', 'nm_materialize_file', 'nm_materialize_symlink'):
        source += function('nomount/nm_inode.c', name)
    source += function('nomount/nm_directory.c', 'nm_directory_lookup') + CASES
    base = out / 'real'
    base.mkdir()
    (base / 'sibling').write_text('source')
    (base / 'folder').mkdir()
    (out / 'alias').symlink_to(base)
    links = {'relative': 'sibling', 'absolute': base / 'sibling', 'dangling': 'missing',
             'directory': 'folder', 'loop': 'loop'}
    for name, target in links.items():
        (base / name).symlink_to(target)
    paths = [out / 'alias' / name for name in links] + [base / 'sibling']
    compile_run(source, out / 'links', paths)


if __name__ == '__main__':
    main()
