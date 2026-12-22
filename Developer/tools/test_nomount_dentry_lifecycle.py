#!/usr/bin/env python3
"""#27 离线回放：输入解压 Image 与同包 kallsyms。只运行宿主构建的生产识别器。"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from test_nomount_v230 import ROOT, function

sys.path.insert(0, str(ROOT / 'nomount/tools'))
from offset_source import read_offsets

IMAGE_SHA256 = 'd9bdd1649da8ae8939d4b2dc29ad19b48c05cee0601859c6a66b55f078bbf612'
BASE = '0add79b28edc9100f8836bb44113d70d3131cf8d'


def image_inputs(image, symbols):
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != IMAGE_SHA256:
        raise ValueError('expected the decompressed #27 Image')
    addresses = {}
    for row in symbols.read_text().splitlines():
        fields = row.split()
        if len(fields) == 3:  # 排除外部模块
            addr, kind, name = fields
            addresses.setdefault(name, set()).add(int(addr, 16))
    origin, = addresses['_text']
    offsets = {k: next(iter(v)) - origin for k, v in addresses.items() if len(v) == 1}
    offsets = {k: v for k, v in offsets.items() if 0 <= v < len(data)}
    assert data.startswith(b'Linux version 4.19.113-perf+', offsets['linux_banner'])
    assert offsets['_etext'] == offsets['__start_rodata']
    # 本样本 __per_cpu_end 紧接 RELA。用两组独立的表项与回调核对链接基址。
    entries = {}
    for pos in range(offsets['__per_cpu_end'], len(data)-23, 24):
        address, kind, addend = struct.unpack_from('<QQQ', data, pos)
        if not (address or kind or addend):
            break
        assert kind == 0x403 and address not in entries
        entries[address] = addend
    assert len(entries) == 88251

    def anchor(table, slot, callback):
        matches = {target - offsets[callback] for address, target in entries.items()
                   if address - offsets[table] - slot == target - offsets[callback]}
        base, = matches
        return base

    base = anchor('def_blk_fops', 8, 'block_llseek')
    assert base == anchor('simple_dir_operations', 56, 'dcache_readdir')
    # 只在宿主数据副本重定位这几张表，保持函数原始字节及其相对距离。
    relocations = []
    for name, size in [('def_blk_fops', 256), ('simple_dir_operations', 256),
                       ('inode_init_always.no_open_fops', 256), ('sdcardfs_ci_dops', 112),
                       ('key_type_user', 56)]:
        offset = offsets[name]
        assert offsets['_etext'] <= offset <= len(data) - size
        for at in range(offset, offset + size, 8):
            if base + at in entries:
                target = entries[base + at] - base
                assert 0 <= target < len(data) and not struct.unpack_from('<Q', data, at)[0]
                relocations.append((at, target))
    return offsets, relocations


PRE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/mman.h>
#include <unistd.h>
#undef EOPNOTSUPP
#define EOPNOTSUPP 95
#define __user
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
#define nm_log_info(...) printf(__VA_ARGS__)
#define nm_log_error(...) printf(__VA_ARGS__)
#define kfunc_def(name) (*host_##name)
#define kfunc(name) host_##name
struct rcu_head {void *next,*func;};
typedef void (*rcu_callback_t)(struct rcu_head*);
static unsigned char *arena;
static const char *redirect_from, *redirect_to;
static unsigned long kallsyms_lookup_name(const char*);
static unsigned long kallsyms_lookup_name_by_suffix(const char*);
'''

PROBE = r'''
#define PHASE(name,expr) do { int status=(expr); printf("PHASE %s %d\n",name,status); } while(0)
static int lifecycle(const uint32_t *kill) {
    return nm_find_dentry_lifecycle(kill,kallsyms_lookup_name("lockref_mark_dead"),
                                    kallsyms_lookup_name("_stext"),kallsyms_lookup_name("_etext"));
}
// 保护页紧跟第 17 条；PC 相对 BL 按原距离平移，不读取真实调用目标以外的空间。
static void check_windows(const uint32_t *kill) {
    size_t page=getpagesize();
    char *map=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
    assert(map!=MAP_FAILED && !mprotect(map+page,page,PROT_NONE));
    uint32_t *w=(uint32_t*)(map+page)-17;
    memcpy(w,kill,17*4);
    uintptr_t dead=kallsyms_lookup_name("lockref_mark_dead")+(uintptr_t)w-(uintptr_t)kill;
    struct struct_offset saved=struct_offset;
    for(unsigned rd=0;rd<32;rd++){
        w[9]=(kill[9]&~31U)|rd;
        int want=(rd==22 || (rd==21 && !BASELINE)) ? 0 : -EOPNOTSUPP;
        struct_offset=saved;
        assert(nm_find_dentry_lifecycle(w,dead,0,0)==want);
        if(!want) assert(struct_offset.dop_init==40 && struct_offset.dop_release==48);
        else assert(struct_offset.dop_init==-1 && struct_offset.dop_release==-1);
    }
    w[9]=kill[9];
    // x21 必须有样本中的独立栈保存；仅改目的为旧 x22 时，原入口不增加新前提。
    w[1]=(kill[1]&~31U)|22;
    assert(nm_find_dentry_lifecycle(w,dead,0,0)==-EOPNOTSUPP);
    w[9]=(kill[9]&~31U)|22;
    assert(!nm_find_dentry_lifecycle(w,dead,0,0));
    assert(!munmap(map,2*page));
    // 合成另一分支的旧 x22 正例；每次只把目的改为 x21，不能放宽 PAC 或 SCS。
    uint32_t pac[]={0xd503233f,kill[0],kill[1],kill[2],kill[3],kill[4],kill[5],
        0x88dffe89,kill[7],0x9a8803f6,0x34000409,0xb9400008,kill[6],0x12800fe9,0xb9005c09,
        kill[12],kill[13],kill[14],kill[15],kill[16]};
    assert(!nm_find_dentry_lifecycle(pac,0,0,0));
    pac[9]=kill[9];
    assert(nm_find_dentry_lifecycle(pac,0,0,0)==-EOPNOTSUPP);
    uint32_t scs[]={0xf800865e,kill[0],kill[1],kill[2],kill[3],kill[4],kill[5],
        kill[6],kill[7],kill[8],0x9a8803f6,kill[10],kill[11],0x36200188,kill[13],
        0xf9401d15,0x90000008,0x91000108,0xcb0802a8,0x93c80908,0xf100051f,0x54000062,
        kill[14],0xd63f02a0};
    dead=(uintptr_t)&scs[11]+inst_get_bl_label(scs[11]);
    assert(!nm_find_dentry_lifecycle(scs,dead,0,0));
    scs[10]=kill[9];
    assert(nm_find_dentry_lifecycle(scs,dead,0,0)==-EOPNOTSUPP);
    struct_offset=saved;
}
static void check_rejections(uint32_t *kill) {
    // 只在内存副本变异，一个反例只翻转一个字段；同时检查组合入口。
    const struct {unsigned index;uint32_t mask;} cases[]={
        {4,1U<<5}, {5,1U<<10}, {6,1}, {7,1U<<16}, {8,1U<<16},  // parent、锁、对象、CMP、x0
        {9,1U<<31}, {9,1U<<12}, {9,1U<<5}, {9,1U<<16}, {9,1U<<10}, // sf、条件、Rn、Rm、操作
        {10,1}, {11,1U<<5}, {12,1U<<19}, {12,1U<<7}, // BL、flags 来源、bit、跳转范围
        {13,1U<<10}, {14,1U<<16}, {15,1U<<5}, {15,1U<<11}, {16,1U<<5} // d_op、实参、槽及 BLR
    };
    struct struct_offset saved=struct_offset;
    uint32_t csel=kill[9];
    for(unsigned rd=0;rd<32;rd++){
        struct_offset=saved;
        kill[9]=(kill[9]&~31U)|rd;
        if(rd!=22 && (rd!=21 || BASELINE)){
            assert(calculate_function_directory_callbacks()==-EOPNOTSUPP);
            assert(struct_offset.dop_init==-1 && struct_offset.dop_release==-1 && struct_offset.dir_actor_abi==-1);
            continue;
        }
        assert(!calculate_function_directory_callbacks());
        assert(struct_offset.dop_init==40 && struct_offset.dop_release==48 && struct_offset.dir_actor_abi==0);
        struct_offset=saved;
        assert(!lifecycle(kill));
        for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);i++){
            struct_offset=saved;
            kill[cases[i].index]^=cases[i].mask;
            assert(lifecycle(kill)==-EOPNOTSUPP);
            assert(calculate_function_directory_callbacks()==-EOPNOTSUPP);
            assert(struct_offset.dop_init==-1 && struct_offset.dop_release==-1 && struct_offset.dir_actor_abi==-1);
            kill[cases[i].index]^=cases[i].mask;
        }
    }
    kill[9]=csel;
    struct_offset=saved;
}
static void probe(void) {
    uint32_t *kill=(void*)kallsyms_lookup_name("__dentry_kill");
    const uint32_t *actor=(void*)kallsyms_lookup_name("empty_dir_readdir");
    assert(kill && actor && kill[9]==0x9a8803f5U);
    assert((uintptr_t)&kill[10]+inst_get_bl_label(kill[10])==kallsyms_lookup_name("lockref_mark_dead"));
    PHASE("objects",calculate_offsets());
    PHASE("rule",nm_prepare_rule_layout());
    PHASE("file",nm_prepare_file_layout());
    struct struct_offset before=struct_offset;
    PHASE("operations",nm_prepare_operation_sizes());
    struct struct_offset after=struct_offset;
    struct_offset=before;
    PHASE("inode_callbacks",calculate_function_inode_callbacks());
    PHASE("super_callbacks",calculate_function_super_callbacks());
    PHASE("directory_offsets",calculate_function_directory_offsets());
    assert(struct_offset.dentry_lock==88 && struct_offset.dentry_ops==96);
    struct struct_offset clean=struct_offset;
    uint32_t original[17];
    memcpy(original,kill,sizeof(original));
    check_windows(kill);
    check_rejections(kill);
    assert(!memcmp(original,kill,sizeof(original)));
    PHASE("lifecycle",lifecycle(kill));
    struct_offset=clean;
    PHASE("actor",nm_find_directory_actor(actor));
    struct_offset=clean;
    PHASE("directory_callbacks",calculate_function_directory_callbacks());
    printf("SLOTS %d %d %d\n",struct_offset.dop_init,struct_offset.dop_release,struct_offset.dir_actor_abi);
    PHASE("acl_tail",nm_find_set_acl_vfs((void*)kallsyms_lookup_name("set_posix_acl")));
    PHASE("cache_tail",nm_find_super_cache_vfs((void*)kallsyms_lookup_name("super_cache_count")));
    PHASE("alignment",nm_find_operation_alignment((void*)kallsyms_lookup_name("list_lru_count_node")));
    PHASE("canonical",nm_find_dentry_canonical((void*)kallsyms_lookup_name("sdcardfs_ci_dops"),
          kallsyms_lookup_name("sdcardfs_canonical_path"),kallsyms_lookup_name("_stext"),kallsyms_lookup_name("_etext")));
    if(BASELINE) return; // 原构建在 operation sizes 处返回，不能用未初始化尺寸测试后续阶段。
    struct_offset=after;
    PHASE("native_symbols",nm_prepare_native());
    PHASE("rule_symbols",nm_prepare_rule_functions());
    PHASE("file_symbols",nm_prepare_file_functions());
    PHASE("inode_layout",nm_prepare_inode_layout());
    PHASE("inode_symbols",nm_prepare_inode_functions());
    PHASE("prepare_setattr",nm_prepare_setattr());
    PHASE("optional_setattr",nm_setattr_derivation_status);
    PHASE("link_prefix",nm_prepare_link_prefix(!kallsyms_lookup_name("vfs_get_link")));
    PHASE("directory_layout",nm_prepare_directory_layout());
    PHASE("directory_symbols",nm_prepare_directory_functions());
    PHASE("virtual_directory",nm_prepare_virtual_directory_abi());
    PHASE("virtual_symbols",nm_prepare_virtual_directory_functions());
    PHASE("topology",nm_prepare_topology_abi());
    PHASE("topology_symbols",kallsyms_lookup_name("d_hash_and_lookup") &&
          kallsyms_lookup_name("shrink_dcache_parent") ? 0 : -ENOENT);
    PHASE("backing_directory",nm_prepare_backing_directory_functions());
    PHASE("backing_inode",nm_prepare_backing_inode_functions());
    PHASE("permission_ready",nm_permission_ready() ? 0 : -ENODEV);
    int slot,second;
    PHASE("optional_dac_slots",nm_common_owned_permission(&slot,&second));
    PHASE("optional_dac_call",nm_confirm_generic_dac_abi());
    PHASE("control",nm_prepare_control_layout());
#if !BASELINE
    PHASE("key_tail",calculate_function_key_type_size());
    PHASE("key_capacity",nm_owned_operation_size(NM_KEY_TYPE));
    assert(struct_offset.key_type_size==-1 && struct_offset.key_callbacks==24);
    assert(kallsyms_lookup_name_by_suffix("__mutex_init") && kallsyms_lookup_name_by_suffix("mutex_lock")
           && kallsyms_lookup_name_by_suffix("mutex_unlock"));
#endif
    PHASE("control_offsets",calculate_function_control_offsets());
    PHASE("key_callbacks",calculate_function_key_callbacks());
    const uint32_t *reg=(void*)kallsyms_lookup_name("register_key_type");
    const uint32_t *init=(void*)kallsyms_lookup_name("key_instantiate_and_link");
    assert(reg && init && kallsyms_lookup_name("strcmp"));
    PHASE("key_name",nm_check_key_name(reg,kallsyms_lookup_name("strcmp")));
    int lock_call,class_call,class_offset;
    PHASE("key_registration",nm_find_key_registration(reg,kallsyms_lookup_name("strcmp"),
                                                    &lock_call,&class_call,&class_offset));
    PHASE("key_slot",nm_find_key_callback_slot(init));
    // 独立核对真实注册入口的寄存器链，不填入或修改任何字段。
    assert(nm_move(reg[5],19,0) && nm_add_at(reg[2],29,31,0));
    for(unsigned i=0;i<5;i++) assert(nm_rule_entry_save(reg[i]));
    assert(inst_is_add_imm(reg[6]) && inst_get_add_imm_sf(reg[6]) && !inst_get_add_imm_rd(reg[6])
           && !inst_get_add_imm_rn(reg[6]) && !inst_get_add_imm_sh(reg[6]));
    assert(nm_move32(reg[7],1,31) && nm_zero64(reg[8],2) && inst_is_bl(reg[9]));
    assert(nm_page_address(reg+10,0) && inst_is_bl(reg[12]));
    assert(nm_page_address(reg+13,21) && !nm_page_address(reg+13,22));
    assert(nm_load_at(reg[15],22,21,0) && nm_compare(reg[16],22,21));
    assert(nm_load_at(reg[18],20,19,0) && nm_move(reg[19],23,22));
    assert(nm_load_unscaled(reg[20],0,23,-120,0) && nm_move(reg[21],1,20));
    assert(inst_is_bl(reg[22]) && (uintptr_t)(reg+22)+inst_get_bl_label(reg[22])==kallsyms_lookup_name("strcmp"));
#if !BASELINE
    check_key_roles((uint32_t*)reg);
    PHASE("readonly_pair",calculate_function_xattr_readonly_pair());
    check_readonly();
    PHASE("prepare_inodes",nm_control_prepare_inodes());
#endif
}
'''


def host_source(offsets, relocations, size, baseline):
    nm = ROOT / 'nomount'
    if baseline:
        def frozen(name):
            return subprocess.check_output(['git', 'show', f'{BASE}:nomount/{name}'], cwd=ROOT, text=True)
        code = frozen('nm_offsets.c')
        for path in ('nm_xattr_signature.c', 'nm_xattr_entry_signatures.c'):
            code = code.replace(f'#include "{path}"', frozen(path))
    else:
        code = read_offsets(nm / 'nm_offsets.c')[0]
    native = (nm / 'nm_native.c').read_text().split('#undef NM_NATIVE_LOOKUP')[0]
    for stem in ('rules', 'file', 'security', 'inode', 'directory', 'virtual_directory',
                 'backing_directory', 'backing_inode'):
        directory = 'nomount/backing' if stem.startswith('backing_') else 'nomount'
        path = f'{directory}/nm_{stem}.c'
        body = (ROOT / path).read_text()
        entry = function(path, 'nm_prepare_'+('rule' if stem=='rules' else stem)+'_functions')
        start = body.index('static struct inode* kfunc_def(nm_new_inode)') if stem=='inode' else 0
        native += '\n' + body[start:body.index(entry)] + entry
    native += function('nomount/nm_inode.c', 'nm_prepare_link_prefix')
    native += (nm / 'nm_permission_shape.c').read_text()
    native += (nm / 'nm_setattr.c').read_text().split('static int nm_setattr_context(')[0]
    fixture = ''
    inputs = ''
    if not baseline:
        fixture = (ROOT / 'Developer/tools/nomount_issue27_probe.h').read_text()
        fixture += function('nomount/control/nm_control.c', 'nm_control_prepare_inodes')
        inputs = ''.join((nm / f'nm_{stem}.c').read_text() for stem in
                         ('xattr_entry_signatures', 'xattr', 'xattr_write', 'xattr_extra', 'mutation'))
    names = set(re.findall(r'"([A-Za-z_][A-Za-z0-9_.$]*)"', code + native + PROBE + inputs + fixture))
    names.update(re.findall(r'NM_NATIVE_LOOKUP\(\w+, (\w+)\);', native))
    source = PRE + (ROOT / 'kpm_utils.h').read_text().split('// instruction\n', 1)[1].rsplit('#endif', 1)[0]
    source += '\n#include "nm_structs.h"\n'
    # 原日志已确认 BTF 不可用；只替换 BTF 入口，不替换任何函数识别结果。
    unavailable = ''.join('static int calculate_btf_'+name+'(bool *p){*p=true;return -ENODATA;}\n'
                          for name in sorted(set(re.findall(r'calculate_btf_(\w+)\(&unavailable\)',
                                                           code + (nm / 'nm_operations.c').read_text()))))
    unavailable += 'static int calculate_btf_setattr(struct nm_setattr_layout *l,bool *p){*p=true;return -ENODATA;}\n'
    source += code.replace('#include "nm_btf.c"', unavailable).replace(
        '__attribute__((section(".data.re_offsets"), used))', '')
    source += (nm / 'nm_operations.c').read_text().split('// 原表按')[0] + native
    # 所有生成的标识符来自仓库；附件只贡献已检查的数值偏移。
    for suffix in ('', '_by_suffix'):
        source += 'static unsigned long kallsyms_lookup_name'+suffix+'(const char *s){\n'
        if suffix and not baseline:
            source += 'if(redirect_from && !strcmp(s, redirect_from)){if(!redirect_to)return 0;s=redirect_to;}\n'
        for name in sorted(names):
            value = offsets.get(name)
            if value is None and suffix:
                matches = [v for k, v in offsets.items() if k.startswith((name+'.', name+'$'))
                           and not k.endswith('.cfi_jt')]
                if len(matches) == 1:
                    value = matches[0]
            if value is not None:
                source += f'if(!strcmp(s,"{name}"))return (uintptr_t)(arena+{value}U);\n'
        source += 'return 0;}\n'
    source += f'#define BASELINE {int(baseline)}\n' + fixture + '\n' + PROBE + f'''
int main(int argc,char**argv){{
    assert(argc==2);size_t size={size};
    assert(!posix_memalign((void**)&arena,4096,size));
    FILE *file=fopen(argv[1],"rb");assert(file&&fread(arena,1,size,file)==size);fclose(file);
'''
    source += ''.join(f'*(uintptr_t*)(arena+{at})=(uintptr_t)(arena+{dest});\n' for at, dest in relocations)
    return source + 'probe();free(arena);return 0;}\n'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image', type=Path, required=True)
    p.add_argument('--symbols', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--baseline', action='store_true')
    args = p.parse_args()
    offsets, relocations = image_inputs(args.image, args.symbols)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    code = host_source(offsets, relocations, args.image.stat().st_size, args.baseline)
    (out / 'probe.c').write_text(code)
    subprocess.run(['clang', '-std=gnu11', '-g', '-Werror', '-fsanitize=address,undefined',
                    '-fno-sanitize-recover=all', '-I', str(ROOT / 'nomount'), str(out / 'probe.c'),
                    '-o', str(out / 'probe')], check=True)
    result = subprocess.run([str(out / 'probe'), str(args.image)], text=True, stdout=subprocess.PIPE)
    (out / 'probe.log').write_text(result.stdout)
    print(result.stdout)
    result.check_returncode()
    phases = {name: int(status) for name, status in re.findall(r'^PHASE (\w+) (-?\d+)$', result.stdout, re.M)}
    for name in ('objects', 'rule', 'file', 'inode_callbacks', 'super_callbacks', 'directory_offsets', 'actor'):
        assert phases[name] == 0, (name, phases)
    for name in ('lifecycle', 'directory_callbacks', 'operations'):
        assert phases[name] == (-95 if args.baseline else 0), (name, phases)
    assert ('SLOTS -1 -1 -1' if args.baseline else 'SLOTS 40 48 0') in result.stdout
    if not args.baseline:
        assert 'operation extents inode/super/dentry=256/272/192' in result.stdout
        for name in ('native_symbols', 'rule_symbols', 'file_symbols', 'inode_layout', 'inode_symbols',
                     'prepare_setattr', 'link_prefix', 'directory_layout', 'directory_symbols',
                     'virtual_directory', 'virtual_symbols', 'topology', 'topology_symbols',
                     'backing_directory', 'backing_inode', 'permission_ready', 'control_offsets'):
            assert phases[name] == 0, (name, phases)
        for name, expected in dict(control=0, key_callbacks=0, key_name=0, key_registration=120, key_slot=24,
                                   key_tail=-2, key_capacity=512, optional_setattr=-95,
                                   readonly_pair=0, prepare_inodes=0).items():
            assert phases[name] == expected, (name, phases)
        print('PASS: registration roles, callback table, owned capacity, read-only xattr and publication gates')
    receipt = {'mode': 'baseline' if args.baseline else 'candidate', 'image_sha256': IMAGE_SHA256,
               'phases': phases, 'scope': 'Offline production probes; no native execution or device load'}
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('PASS: bounded lifecycle, 32 destinations, PAC/SCS controls, argument and callback mutations')


if __name__ == '__main__':
    main()
