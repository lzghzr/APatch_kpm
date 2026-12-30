#!/usr/bin/env python3
"""Exercise the adapted CLI with actual module trees and a strict GET_LIST/DEL state model."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from test_nomount_dev106 import DELETE
import test_nomount_module_cli as cli


def wire(row, add):
    v, r = row['v'].encode(), row['r'].encode()
    scope = (row['uid'], row['uid_end'], row['deny'], row['deny_end'])
    if add:
        return struct.pack('<IIIIIHH', row['flags'], *scope, len(v), len(r)) + v + r
    return struct.pack('<IIIIH', *scope, len(v)) + v


def check(root):
    marker = '  batches++;p->arg1=p->data_size;'
    assert cli.POST.count(marker) == 1
    cli.POST = DELETE + cli.POST.replace(marker, '  if(p->cmd==NM_CMD_DEL_RULE)return fixture_delete(p);\n' + marker)
    cli.build(root)
    mods, shared = root / 'modules', root / 'shared'
    shared.mkdir()
    for name in ('A', 'AB'):
        link = root / ('alias_' + name)
        link.symlink_to(shared, target_is_directory=True)
        source = mods / name / link.relative_to('/') / 'file'
        source.parent.mkdir(parents=True)
        source.write_text(name)
    page, state, cap = root / 'page', root / 'state', root / 'capture'
    target = '--targets=' + root.parts[1]
    cases = 0

    def run(op, which, active=(), expected=0, *, version='24', extra=()):
        nonlocal cases
        cases += 1
        page.write_bytes(b''.join(wire(row, True) for row in active))
        state.write_bytes(b''.join(wire(row, False) for row in active))
        cap.write_bytes(b'')
        args = ['--all', '--only=' + which] if isinstance(which, str) else which
        result = subprocess.run([str(root / 'cli'), 'module', op, *args, target, *extra], timeout=15,
                                env=dict(os.environ, MODULE_DIR=str(mods), MODULES=str(mods), VERSION=version,
                                         RULE_PAGE=str(page), DEL_STATE=str(state), CAPTURE=str(cap),
                                         UBSAN_OPTIONS='halt_on_error=1'), capture_output=True, text=True)
        rows = cli.records(cap)
        assert result.returncode == expected, (op, which, result, rows)
        assert 'Sanitizer' not in result.stderr and 'runtime error:' not in result.stderr
        assert result.stderr.rstrip().endswith(f'nm_{op}_status={expected}'), result.stderr
        return rows

    a, = run('load', 'A')
    b, = run('load', 'AB')
    assert a['v'] != b['v'] and a['r'] != b['r']
    winner = dict(b, v=a['v'])  # load --all reuses A's spelling, but AB supplies the file
    for active in (b, winner):
        for which in ('A', [str(mods / 'A')]):
            assert run('unload', which, [active], 1) == []
            assert state.read_bytes() == wire(active, False)
        for which in ('AB', 'A,AB', ['--all']):
            deleted, = run('unload', which, [active])
            assert deleted['v'] == active['v'] and not state.read_bytes()
    for version in ('22', '23'):
        assert not run('unload', 'A', [b], 1, version=version)
        assert state.read_bytes() == wire(b, False)
    # Old drivers can keep an explicit full range next to a default rule. The
    # requested scope must win even if only the fallback belongs to this module.
    full = dict(winner, uid_end=0xffffffff)
    all_uids = ['--uid-range', 'all']
    for version in ('22', '23', '24'):
        for active in ([a, full], [full, a]):
            assert not run('unload', 'A', active, 1, version=version, extra=all_uids)
            assert state.read_bytes() == b''.join(wire(row, False) for row in active)
            deleted, = run('unload', 'AB', active, version=version, extra=all_uids)
            assert wire(deleted, False) == wire(full, False) and state.read_bytes() == wire(a, False)
            deleted, = run('unload', 'A', active, version=version)
            assert wire(deleted, False) == wire(a, False) and state.read_bytes() == wire(full, False)
        # A fallback may supply a spelling but cannot authorize deleting the default.
        deleted, = run('unload', 'AB', [winner], 1, version=version, extra=all_uids)
        assert wire(deleted, False) == wire(full, False) and state.read_bytes() == wire(winner, False)
        assert not run('unload', 'A', [winner], 1, version=version, extra=all_uids)
        assert state.read_bytes() == wire(winner, False)
    excluded = dict(winner, deny=100, deny_end=200)
    deleted, = run('unload', 'AB', [excluded], 1, extra=all_uids + ['--uid-excluded', '100-200'])
    assert deleted['v'] == b['v'] and state.read_bytes() == wire(excluded, False)
    (mods / 'AB' / 'disable').touch()
    assert not run('unload', ['--all'], [b], 1)
    assert state.read_bytes() == wire(b, False)
    assert len(run('unload', [str(mods / 'AB')], [b])) == 1 and not state.read_bytes()
    deleted, = run('unload', 'A', [b], 1, extra=['--uid', '123'])
    assert deleted['v'] == a['v'] and state.read_bytes() == wire(b, False)
    assert not run('unload', 'A', [dict(b, r='', flags=4)], 1)
    assert not run('unload', 'A', [dict(winner, r='', flags=4)], 1)
    assert not run('unload', 'A', [dict(winner, r='')], 1)
    # An unrelated owner must never be removed as a fallback, even on partial success.
    own = Path(a['r']).with_name('own')
    own.write_text('own')
    other = dict(a, v=str(Path(a['v']).with_name('own')), r=str(own))
    deleted, = run('unload', 'A', [winner, other], 1)
    assert deleted['v'] == other['v'] and state.read_bytes() == wire(winner, False)
    # A directory link maps to an external source. GET_LIST retains the final link, not its target.
    external = root / 'outside'
    external.mkdir()
    (external / 'file').symlink_to('missing')
    module = mods / 'links'
    link = module / Path(a['v']).relative_to('/').parent
    link.parent.mkdir(parents=True)
    link.symlink_to(external, target_is_directory=True)
    linked = dict(a, r=str(external / 'file'))
    assert len(run('unload', 'links', [linked])) == 1 and not state.read_bytes()
    assert not run('unload', 'links', [winner], 1) and state.read_bytes() == wire(winner, False)
    marker_dir = mods / 'mask' / Path(a['v']).relative_to('/')
    marker_dir.mkdir(parents=True)
    (marker_dir / '.remove').touch()
    whiteout = dict(a, r='', flags=4)
    assert len(run('unload', 'mask', [whiteout])) == 1 and not state.read_bytes()
    assert not run('unload', 'mask', [dict(whiteout, v=b['v'])], 1)
    assert not run('unload', 'mask', [winner], 1) and state.read_bytes() == wire(winner, False)
    print(f'PASS {cases} CLI scope cases; alias, reused spelling, prefix, eligibility, UID, partial success')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='nm-scope-') as work:
        check(Path(work).resolve())
