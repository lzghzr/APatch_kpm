#!/usr/bin/env python3
"""TST-008: offline replay of archived module loaders against the two KPM ADD paths.

The trees, filesystem types and path lookup are fixtures. This macOS test
never contacts a device or a kernel module. The rejection must come from the
production guard; the fixture never injects the errno under investigation.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

import test_nomount_failure_scope as scope
import test_nomount_module_cli as cli

ROOT = cli.ROOT
KPM = {
    '240': 'nomount-2.4.0-20261221+g9e21e350a028.rfde28dfc.kp48c21d7.gcc12.2.1-aarch64-none-elf#1',
    '241': 'nomount-2.4.1-20261228+gab96dd46df60.rb6970dfa.kp48c21d7.gcc12.2.1-aarch64-none-elf#1',
}
ZIPS = {
    '240': 'nomount-zip-2.4.0-20261221+g7a0c7ca4feb4.zig0.17.1#1',
    '241': 'nomount-zip-2.4.1-20261228+gd786aedb7962.zig0.17.1#1',
}
# Input branches for the five-file sample; a separate 42-file module follows.
CASES = {
    'single': ('demo',),
    'aliases': ('demo', 'demo@1'),
    'missing': ('demo', 'demo@1'),
    'direct': ('demo', 'demo@1'),
    'only_rejected': ('demo@1',),
}

# Both stat() and the kernel path fixture see the same temporary tree.
REDIRECT = r'''
 if(!strcmp(p,"/apex") || !strncmp(p,"/apex/",6)){
    char redirected[PATH_MAX];
    int n=snprintf(redirected,sizeof(redirected),"%s%s",getenv("TARGET"),p);
    if(n<0 || (size_t)n>=sizeof(redirected)) abort();
    return stat(redirected,s);
 }
'''
BRIDGE = r'''
extern int send_host(void*,size_t);
extern void start_host(void);
extern void finish_host(void);
static int fixture_send(struct nm_payload*p, size_t size) {
    if(p->cmd==NM_CMD_ADD_RULE){
        FILE*f=fopen(getenv("CAPTURE"),"ab"); if(!f)abort();
        uint32_t h[]={p->cmd,p->data_size};
        if(fwrite(h,sizeof(h),1,f)!=1 ||
           fwrite(p->buffer,1,p->data_size,f)!=p->data_size || fclose(f)) abort();
    }
    return send_host(p,size);
}
int main(int argc,char**argv){
    start_host();
    int rc=run_cli(argc,argv);
    finish_host();
    return rc;
}
'''
KERNEL = r'''
#include <sys/stat.h>
static int replay_path(const char*name,unsigned flags,struct nm_path*out){
    // Synthetic directory anchors. A rejected anchor may be the first
    // existing ancestor or the requested directory itself.
    if(!flags) return host_resolve("/data/file",out);
    assert(flags==1);
    struct stat st;
    char path[4096];
    int n=snprintf(path,sizeof(path),"%s%s",getenv("TARGET"),name);
    assert(n>0 && (size_t)n<sizeof(path));
    if(stat(path,&st)) return -errno;
    assert(S_ISDIR(st.st_mode));
    if(!strcmp(name,"/apex") || (getenv("DIRECT_TMPFS") && !strcmp(name,"/apex/demo@1/data"))){
        fprintf(stderr,"TMPFS ANCHOR %s\n",name);
        out->dentry=&tmp_dentry;out->mnt=(void*)123;
        path_refs++;return 0;
    }
    return host_resolve("/data/dir",out);
}
void start_host(void){
    // The full 2.4.1 oracle runs separately on its own sources. The cross
    // replay has a distinct entry point; 2.4.0 has different UID semantics.
    assert(!rules_oracle_main());
    nm_topology_ready=true;
    kf_nm_d_hash_and_lookup=cached_child;
    kf_nm_shrink_dcache_parent=shrink_parent;
    fail_stage=0; kf_nm_kern_path=replay_path;
    fprintf(stderr,"BEGIN REPLAY\n");
}
int send_host(void*data,size_t total){
    struct nm_payload*p=data;
    assert(total>=sizeof(*p));
    assert(p->cmd==NM_CMD_GET_VERSION || p->cmd==NM_CMD_ADD_RULE);
    int rc=nm_execute_payload(p,total-sizeof(*p)+sizeof(p->buffer));
    if(p->cmd==NM_CMD_ADD_RULE) assert(p->arg1==p->data_size);
    return rc;
}
void finish_host(void){
    // Inspect the complete published leaf set, including any stray automatic parents.
    for(struct nm_topology_leaf*e=nm_topology_leaves;e;e=e->next){
        assert(!e->automatic && e->leaf->rules && e->leaf->rules->count==1);
        struct nomount_rule*r=e->leaf->rules->rules[0];
        assert(!r->target_uid && !r->uid_end && !r->deny_start && !r->deny_end);
        printf("ACTIVE %.*s\n",(int)e->leaf->v_len,e->leaf->paths);
    }
    clear_tree();
}
'''


def once(body, old, new):
    assert body.count(old) == 1, old[:60]
    return body.replace(old, new)


def user_source(package):
    with ZipFile(package) as archive:
        header = archive.read('sources/nm.h').decode()
        main = archive.read('sources/nm.c').decode()
    start, end = cli.function_span(header, 'nm_send_payload')
    sender = 'static int nm_send_payload(struct nm_payload*p,size_t n){return fixture_send(p,n);}\n'
    header = header[:start] + sender + header[end:]
    header = header[header.index('/* --- DEFS --- */'):].replace('#endif // #ifndef NM_H', '')
    main = once(main, '#include "nm.h"', '')
    main = once(main, 'int main(int argc', 'int run_cli(int argc')
    stat = 'static int fixture_stat(const char*p,struct stat*s){'
    return once(cli.PRE, stat, stat + REDIRECT) + header + main + BRIDGE


def kernel_source(body, commit):
    # Only the wire header and control entry differ among the extracted KPM
    # functions. Use each frozen version, not a mock of the returned status.
    def frozen(path):
        return subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT, text=True)
    for path in ('nomount/nm_memory.c', 'nomount/nm_rules.c', 'nomount/nm_topology.c', 'nomount/nm_inode.c',
                 'nomount/nm_directory_nodes.c', 'nomount/nm_rules.h', 'nomount/nm_structs.h'):
        assert frozen(path) == (ROOT / path).read_text(), path
    for path in ('nomount/nm_protocol.h', 'nomount/control/nm_control.c'):
        body = once(body, (ROOT / path).read_text(), frozen(path))
    extra = '''
static struct nm_inode_owner_prefix tmp_inode={.i_mode=0040755};
static struct nm_dentry_head tmp_dentry={.d_inode=(struct inode*)&tmp_inode};
static struct nm_super_head tmp_super={.s_magic=0x01021994UL};
'''
    fixture = once(scope.C_PRE,
        '(void)inode; return (void*)&fixture_target_super;',
        'return inode==(void*)&tmp_inode?(void*)&tmp_super:(void*)&fixture_target_super;')
    fixture = once(fixture,
        'assert(inode == (struct inode*)&dir_inode); return native_node;',
        'if(inode==(void*)&tmp_inode)return NULL;\n  assert(inode == (struct inode*)&dir_inode); return native_node;')
    body = once(body, scope.C_PRE, extra + fixture)
    body = once(body, 'int main(void)', 'static int original_scope_main(void)')
    # Darwin defines a different errno number; compile the KPM side with the SDK value.
    sdk = (ROOT / 'KernelPatch/kernel/linux/include/uapi/asm-generic/errno.h').read_text()
    err, = [ln for ln in sdk.splitlines() if ln.startswith('#define EOPNOTSUPP ')]
    assert err.split()[2] == '95'
    return once(body, '#include <errno.h>', '#include <errno.h>\n#undef EOPNOTSUPP\n' + err) + KERNEL


def make_tree(work, case):
    modules, target = work / 'modules', work / 'target'
    (target / 'apex/demo/data').mkdir(parents=True)
    if case == 'aliases':
        (target / 'apex/demo@1').symlink_to('demo', target_is_directory=True)
    if case in ('direct', 'only_rejected'):
        (target / 'apex/demo@1/data').mkdir(parents=True)
    for name, branches, count in [('Sample', CASES[case], 5), ('ZLater', ('demo',), 42)]:
        for branch in branches:
            folder = modules / name / 'apex' / branch / 'data'
            folder.mkdir(parents=True)
            for i in range(count):
                (folder / f'{name}{i}').write_text('fixture')
    return modules, target


def replay(out, program, case):
    work = out / f'{program.name}-{case}'
    modules, target = make_tree(work, case)
    cap = work / 'batch'
    env = dict(MODULE_DIR=str(modules), TARGET=str(target), CAPTURE=str(cap),
               UBSAN_OPTIONS='halt_on_error=1')
    if case in ('direct', 'only_rejected'):
        env['DIRECT_TMPFS'] = '1'
    p = subprocess.run([str(program), 'module', 'load', '--all'], env=env,
                       text=True, capture_output=True, timeout=20)
    (work / 'stdout').write_text(p.stdout)
    (work / 'stderr').write_text(p.stderr)
    assert 'Sanitizer' not in p.stderr and 'runtime error:' not in p.stderr, p.stderr
    assert p.returncode in (0, 1), p.stderr[:500]
    _, err = p.stderr.split('BEGIN REPLAY\n')
    rows = cli.records(cap)
    assert all(row['cmd'] == 2 and not any(row[k] for k in ('uid', 'uid_end', 'deny', 'deny_end'))
               for row in rows)
    sample = [row['v'] for row in rows if '/Sample/' in row['r']]
    later = [row['v'] for row in rows if '/ZLater/' in row['r']]
    assert len(rows) == len(sample) + len(later)
    assert sorted(later) == sorted(f'/apex/demo/data/ZLater{i}' for i in range(42))
    if case == 'aliases':
        # Directory iteration can select either spelling, but only once per leaf.
        assert all(Path(v).parent.as_posix() in ('/apex/demo/data', '/apex/demo@1/data') for v in sample)
        assert sorted(Path(v).name for v in sample) == [f'Sample{i}' for i in range(5)]
    else:
        assert sorted(sample) == sorted(f'/apex/{b}/data/Sample{i}' for b in CASES[case] for i in range(5))

    failed = case in ('missing', 'direct', 'only_rejected')
    expected = 5 if failed else 0
    anchor = '/apex' if case == 'missing' else '/apex/demo@1/data'
    anchors = [line.split()[-1] for line in err.splitlines() if line.startswith('TMPFS ANCHOR ')]
    rejected = err.count('inode allocation rejected: tmpfs requires native private initialization')
    assert anchors == [anchor] * expected and rejected == expected, err
    assert p.returncode == int(failed) and err.rstrip().endswith(f'nm_load_status={p.returncode}'), err
    assert err.count('[ERROR]') == int(failed)
    assert ('[ERROR] Sample: errno 95' in err) == failed
    assert ('nm: module load: errno 95' in err) == failed
    live = sorted(line[7:] for line in p.stdout.splitlines() if line.startswith('ACTIVE '))
    surviving = [v for v in sample if not failed or '/demo@1/' not in v]
    assert live == sorted(surviving + later)
    return dict(pair=program.name, case=case, add=len(rows), tmpfs_rejected=rejected,
                anchor=anchors[0] if anchors else None, published=len(live),
                sample_published=len(surviving), rc=p.returncode)


def identity(folder):
    # Reference the archived inputs, not a newly built artifact.
    manifest = json.loads((folder / 'MANIFEST.json').read_text())
    artifact, = manifest['artifacts']
    assert manifest['instance_id'] == folder.name and not manifest['source_dirty']
    return dict(instance_id=folder.name, source_commit=manifest['source_commit'],
                artifact=artifact['name'], sha256=artifact['sha256'])


def main():
    if not __debug__:
        raise SystemExit('Assertions required; run without -O')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--symbols', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    scope.execute([sys.executable, '-B', str(ROOT / 'Developer/tools/test_nomount_failure_scope.py'),
                   '--symbols', str(args.symbols.resolve()), '--output', str(out / 'oracle')], out / 'oracle.log')
    body = (out / 'oracle/publication.c').read_text()
    inputs, results = {}, []
    for version, instance in KPM.items():
        info = inputs['kpm' + version] = identity(ROOT / 'artifacts' / instance)
        (out / f'kpm{version}.c').write_text(kernel_source(body, info['source_commit']))
    for version, instance in ZIPS.items():
        folder = ROOT / 'artifacts/companion/nomount' / instance
        info = inputs['zip' + version] = identity(folder)
        user = out / f'cli{version}.c'
        user.write_text(user_source(folder / info['artifact']))
        for kernel in KPM:
            program = out / f'zip{version}-kpm{kernel}'
            scope.execute(['/usr/bin/clang', '-std=gnu11', '-fsanitize=address,undefined',
                           '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', '-Wno-unused-parameter',
                           '-I', str(ROOT / 'nomount'), str(user), str(out / f'kpm{kernel}.c'),
                           '-o', str(program)], out / (program.name + '.log'))
            for case in CASES:
                row = replay(out, program, case)
                print(row)
                results.append(row)
    receipt = {'scope': 'Developer TST-008: host source replay, synthetic trees and anchors, no device',
               'inputs': inputs, 'oracle': json.loads((out / 'oracle/receipt.json').read_text()),
               'cases': results}
    (out / 'result.json').write_text(json.dumps(receipt, indent=2) + '\n')


if __name__ == '__main__':
    main()
