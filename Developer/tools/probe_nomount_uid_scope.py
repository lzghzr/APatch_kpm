#!/usr/bin/env python3
"""用宿主 CLI 比较两种 v24 作用域编码下的撤销目标；只模拟列表和删除键。"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

import test_nomount_module_cli as cli
from test_nomount_unload_scope import wire


def stored(row, model):
    # 上游 b80b8d5 的 ADD、DEL 对无排除项的完整 UID 范围做同一种归一化。
    scope = row['uid'], row['uid_end'], row['deny'], row['deny_end']
    if model == 'b80b8d5' and scope == (0, 0xffffffff, 0, 0):
        return dict(row, uid_end=0)
    return row


def probe(root, model):
    cli.build(root)
    modules, shared = root / 'modules', root / 'shared'
    shared.mkdir()
    for name in ('A', 'B'):
        alias = root / ('view_' + name)
        alias.symlink_to(shared, target_is_directory=True)
        source = modules / name / alias.relative_to('/') / 'data.txt'
        source.parent.mkdir(parents=True)
        source.write_text(name)

    page, capture = root / 'page', root / 'capture'

    def run(action, selected, args, active=None):
        page.write_bytes(wire(active, True) if active else b'')
        capture.write_bytes(b'')
        result = subprocess.run(
            [str(root / 'cli'), 'module', action, '--all', '--only=' + selected,
             '--targets=' + root.parts[1], *args],
            env=dict(os.environ, MODULE_DIR=str(modules), MODULES=str(modules), VERSION='24',
                     RULE_PAGE=str(page), CAPTURE=str(capture), UBSAN_OPTIONS='halt_on_error=1'),
            timeout=15, stderr=subprocess.PIPE, text=True)
        if result.returncode or not result.stderr.rstrip().endswith(f'nm_{action}_status=0'):
            raise RuntimeError(f'{action} rc={result.returncode}: {result.stderr}')
        rows = cli.records(capture)
        expected = 2 if action == 'load' else 3  # NM_CMD_ADD_RULE / NM_CMD_DEL_RULE
        assert all(row['cmd'] == expected for row in rows)
        return rows

    cases = (
        ('default', 'A,B', []),
        ('all', 'A,B', ['--uid-range', 'all']),
        ('excluded', 'A,B', ['--uid-range', 'all', '--uid-excluded', '100-200']),
        ('single', 'A,B', ['--uid', '123']),
        ('all-same-path', 'B', ['--uid-range', 'all']),
    )
    mismatches = 0
    for label, selected, args in cases:
        # 批量加载时 B 接替 A，保留 A 的路径拼写；单独加载 B 则没有别名替换。
        adds = run('load', selected, args)
        assert len(adds) == len(selected.split(',')) and len({r['v'] for r in adds}) == 1
        assert Path(adds[0]['v']).parent.name == 'view_' + selected[0]
        assert Path(adds[-1]['r']).is_relative_to(modules / 'B')
        active = stored(adds[-1], model)
        delete, = run('unload', 'B', args, active)
        match = wire(stored(delete, model), False) == wire(active, False)
        mismatches += not match
        print(model, label, 'LIST', Path(active['v']).parent.name, 'uid_end', active['uid_end'],
              'DEL', Path(delete['v']).parent.name, 'MATCH' if match else 'MISMATCH')
    return int(mismatches != 0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', choices=('local', 'b80b8d5'), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='nomount-uid-scope-') as directory:
        raise SystemExit(probe(Path(directory).resolve(), args.model))
