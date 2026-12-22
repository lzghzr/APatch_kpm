#!/usr/bin/env python3
"""Run the ZIP's module walker and metamount on host directories with a keyring fixture."""
import argparse
import json
import os
from pathlib import Path
import subprocess

import test_nomount_module_cli as cli


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    out = parser.parse_args().output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    # Keep the existing wire capture; also count version probes and accept boot preparation.
    anchor = 'if(p->magic!=NOMOUNT_MAGIC_SIG)abort();'
    assert cli.POST.count(anchor) == 1
    cli.POST = cli.POST.replace(anchor, anchor + r'''
 FILE *trace=fopen(getenv("TRACE"),"a");if(!trace)abort();
 fprintf(trace,"%u:%zu\n",p->cmd,total_size);fclose(trace);
 if(p->cmd==NM_CMD_CLEAR_RULES || p->cmd==NM_CMD_CLEAR_UIDS || p->cmd==NM_CMD_BLOCK_ISOLATED_UIDS)return 0;
 if(p->cmd==NM_CMD_ADD_RULE && getenv("CONFLICT") && batches==1){batches++;return -EEXIST;}
''')
    cli.build(out)
    root = out / 'modules'
    cases = []

    def file(name):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('fixture')

    def run(label, args, expected=0, **env):
        cap, trace = out / (label + '.bin'), out / (label + '.trace')
        where = dict(os.environ, MODULES=str(root), MODULE_DIR='', CAPTURE=str(cap), TRACE=str(trace))
        where.update(env)
        command = [str(out / 'cli'), 'module', *args] if args else ['/bin/sh', str(boot / 'metamount.sh')]
        r = subprocess.run(command, env=where, capture_output=True, text=True, timeout=30)
        (out / (label + '.log')).write_text(r.stdout + r.stderr)
        assert r.returncode == expected, (label, r.returncode, r.stdout, r.stderr)
        rows = cli.records(cap)
        raw_calls = [tuple(int(x) for x in line.split(':')) for line in trace.read_text().splitlines()]
        calls = [c for c, _ in raw_calls]
        if args:
            # 一次启动协议探测（4096 B）；v2.4.0 首次成功 flush 后最多额外执行一次多页协商（65536 B）。
            assert raw_calls.count((1, 4096)) == 1, (label, raw_calls)
            assert sum(1 for c, sz in raw_calls if c == 1 and sz > 4096) <= 1, (label, raw_calls)
            if args[0] != 'list' and env.get('VERSION') != '25':
                assert r.stderr.splitlines()[-1] == f'nm_{args[0]}_status={expected}'
        cases.append(dict(case=label, exit=expected, rules=len(rows), calls=calls))
        return rows, r

    for mod in ('z last', 'b_bad', "a'first", 'nomount', '.dot'):
        file(f'{mod}/system/{mod}')
    for flag in ('disable', 'remove', 'skip_mount'):
        file(f'drop_{flag}/system/ignored')
        file(f'drop_{flag}/{flag}')
    file('not-a-directory')
    (root / 'root-loop').symlink_to('root-loop')
    paths = ["/system/a'first", '/system/b_bad', '/system/z last']
    for ver in ('22', '23', '24'):
        for op, cmd in [('load', 2), ('unload', 3)]:
            rows, r = run(op + ver, [op, '--all'], VERSION=ver)
            assert [x['v'] for x in rows] == paths and all(x['cmd'] == cmd for x in rows)
            assert r.stderr.count('skipping symlink loop:') == 1
            # load: [启动探测, m1, 多页协商, m2, m3]; unload: [启动探测, GET_LIST 一次, m1, 多页协商, m2, m3]
            expected_calls = [1, 2, 1, 2, 2] if op == 'load' else [1, 9, 3, 1, 3, 3]
            assert cases[-1]['calls'] == expected_calls, (op, ver, cases[-1]['calls'])
    rows, _ = run('subset', ['unload', '--all', "--only=z last,a'first", '--uid-range', '100-300',
                             '--uid-excluded', '125-150', '--targets= system '])
    assert [x['v'] for x in rows] == paths[::2]
    assert all((x['uid'], x['uid_end'], x['deny'], x['deny_end']) == (100, 300, 125, 150) for x in rows)
    for i, args in enumerate([['--all', str(root / 'b_bad')], ['--all', '--all'], ['--only=', '--all'],
                              ['--all', '--only=b_bad', '--only=z last'], ['--all', '--targets=../system'],
                              ['--all', '--targets= '], ['--all', '--unknown']]):
        assert not run(f'invalid-{i}', ['unload', *args], 1)[0]
    assert not run('version', ['load', '--all'], 1, VERSION='25')[0]
    assert not run('missing', ['load', '--all'], 1, MODULE_DIR=str(out / 'missing'))[0]
    assert not run('empty-selection', ['load', '--all', '--only=drop_disable,nomount'])[0]
    rows, _ = run('explicit-disabled', ['unload', str(root / 'drop_disable')])
    assert [x['v'] for x in rows] == ['/system/ignored']
    for op in ('load', 'unload'):
        rows, r = run('middle-' + op, [op, '--all'], 1, FAIL_BATCH='2')
        assert [x['v'] for x in rows] == paths and '[ERROR] b_bad' in r.stderr
    rows, r = run('conflict', ['load', '--all'], 1, CONFLICT='1')
    assert [x['v'] for x in rows] == paths[::2] and '[ERROR] b_bad' in r.stderr

    # The canonical vendor root wins only if included in the same walk.
    file('alias/vendor/value')
    file('alias/module.prop')
    (root / 'alias/system').mkdir()
    (root / 'alias/system/vendor').symlink_to('../vendor')
    for label, targets, backing in [('both', [], 'vendor'), ('system', ['--targets=system'], 'system/vendor')]:
        rows, _ = run('alias-' + label, ['load', '--all', '--only=alias', *targets])
        assert [(x['v'], x['r']) for x in rows] == [('/vendor/value', str(root / 'alias' / backing / 'value'))]
    _, listing = run('links', ['list', '--json', '--only=alias'])
    assert any(x['virtual'] == '/vendor' and x['dir'] for x in json.loads(listing.stdout)['mods'][0]['links'])
    # Same name is insufficient: a different destination must still be walked.
    file('other/vendor/top')
    file('other/content/side')
    (root / 'other/system').mkdir()
    (root / 'other/system/vendor').symlink_to('../content')
    rows, _ = run('different-source', ['load', '--all', '--only=other'])
    assert {x['v'] for x in rows} == {'/vendor/top', '/vendor/side'}
    for mod in ('one', 'two'):
        file(mod + '/system/same')
    rows, _ = run('dedup', ['unload', '--all', '--only=one,two'])
    assert [x['v'] for x in rows] == ['/system/same']
    for i in range(110):
        file(f'packed/system/dir/value {i:03}')
    file('packed/system/dir/.replace')
    file('packed/system/dir/.remove')
    for op in ('load', 'unload'):
        rows, _ = run('packed-' + op, [op, '--all', '--only=packed'])
        assert len(rows) == 111 and rows[0]['v'] == '/system/dir'
        assert len(cases[-1]['calls']) > 2
        run('normal-' + op, [op, str(root / 'packed'), '--targets=system'])
        assert (out / f'packed-{op}.bin').read_bytes() == (out / f'normal-{op}.bin').read_bytes()

    # Run the real boot script against the compiled CLI, not a mock of --all.
    boot = out / 'data/adb/modules/nomount'
    (boot / 'bin').mkdir(parents=True)
    (boot / 'bin/nm').symlink_to(out / 'cli')
    (out / 'boot_id').write_text('fixture\n')
    for script in ('metamount.sh', 'common.sh', 'boot-completed.sh'):
        source = (cli.ROOT / 'nomount/module' / script).read_text()
        (boot / script).write_text(source.replace('/data/adb', str(out / 'data/adb'))
                                   .replace('/proc/sys/kernel/random/boot_id', str(out / 'boot_id')))
    custom = out / 'custom'
    custom.mkdir()
    for name in ('z last', 'b_bad', "a'first"):
        (custom / name).symlink_to(root / name)
    file('b_bad/system/badscan/value')
    rows, _ = run('metamount', [], 1, MODULE_DIR=str(custom) + '/', SCAN_FAIL='1')
    assert [x['v'] for x in rows] == paths
    data = out / 'data/adb/nomount'
    log = (data / 'nomount.log').read_text()
    assert log.count('[INFO] 加载 ') == 3 and '[ERROR] b_bad' in log and '已保留成功规则' in log
    assert (data / '.booting').read_text().strip() == 'fixture'
    subprocess.run(['/bin/sh', str(boot / 'boot-completed.sh')], check=True)
    assert not (data / '.booting').exists()
    (out / 'receipt.json').write_text(json.dumps(cases, ensure_ascii=False, indent=2) + '\n')
    print('PASS', len(cases), 'batch cases; single probe, filters, aliases, failure scope and boot receipt')


if __name__ == '__main__':
    main()
