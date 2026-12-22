"""按入口的包含顺序读取 NoMount 偏移推导，保留旧单文件和宿主夹具自己的条件编译。"""
import re


PART = re.compile(r'^#include "(offsets/[a-zA-Z0-9_]+\.c)"[ \t]*$', re.M)
LICENSE = '/* SPDX-License-Identifier: GPL-2.0-or-later */\n'


def read_offsets(path):
    """返回逻辑源码和实际读取的片段路径；不展开 BTF、xattr 等原有 include。"""
    parts = []

    def include(match):
        part = path.parent / match[1]
        if part in parts:
            raise ValueError(f'duplicate offset fragment: {part}')
        text = part.read_text()
        if PART.search(text):
            raise ValueError(f'nested offset fragment: {part}')
        parts.append(part)
        # 入口已有同一许可证；include 行保留的换行即片段末尾的换行。
        return text.removeprefix(LICENSE).removesuffix('\n')

    return PART.sub(include, path.read_text()), parts
