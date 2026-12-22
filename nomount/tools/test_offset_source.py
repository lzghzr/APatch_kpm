#!/usr/bin/env python3
"""检查实际偏移片段清单，以及单文件和拆分输入的扫描边界。"""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from check_vfs_windows import WINDOWS
from offset_source import read_offsets


class OffsetSourceTests(unittest.TestCase):
    def test_production_inventory(self):
        module = Path(__file__).resolve().parents[1]
        source, parts = read_offsets(module / 'nm_offsets.c')
        self.assertTrue(parts)
        self.assertCountEqual(parts, (module / 'offsets').glob('*.c'))
        for _, name, _ in WINDOWS:
            self.assertEqual(source.count('static int ' + name + '('), 1)
        self.assertIn('#include "nm_btf.c"', source)
        self.assertIn('#include "nm_xattr_signature.c"', source)

    def test_order_and_legacy_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            entry = Path(tmp) / 'source.c'
            (entry.parent / 'offsets').mkdir()
            entry.write_text('original\n')
            self.assertEqual(read_offsets(entry), ('original\n', []))
            entry.write_text('#include "offsets/z.c"\nmid\n#include "offsets/a.c"\n')
            first, last = (entry.parent / 'offsets' / name for name in ('z.c', 'a.c'))
            first.write_text('one\n')
            last.write_text('two\n')
            self.assertEqual(read_offsets(entry), ('one\nmid\ntwo\n', [first, last]))
            entry.write_text('#include "offsets/z.c"\n' * 2)
            with self.assertRaises(ValueError):
                read_offsets(entry)

    def test_scanner_reads_the_supplied_tree(self):
        tool = Path(__file__).with_name('check_vfs_windows.py')
        with tempfile.TemporaryDirectory() as tmp:
            entry = Path(tmp) / 'source.c'
            part = entry.parent / 'offsets' / 'operations.c'
            part.parent.mkdir()
            entry.write_text('#include "offsets/operations.c"\n')
            for expression, expected in ((None, 1), ('0', 0), ('30', 1), ('p', 2)):
                with self.subTest(index=expression):
                    if expression:
                        part.write_text(''.join(f'static int {name}(const unsigned* src) '
                                                f'{{ return src[{expression}]; }}\n' for _, name, _ in WINDOWS))
                    run = subprocess.run([sys.executable, str(tool), '--source', str(entry)],
                                         text=True, capture_output=True)
                    self.assertEqual(run.returncode, expected, run.stdout + run.stderr)


if __name__ == '__main__':
    unittest.main()
