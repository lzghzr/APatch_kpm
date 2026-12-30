#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""流程工具自检（维护者所有）：把历轮发现过的判据漂移做成常驻回归用夹具。

覆盖的回归项（每一项都来自一次真实发现）：
  1. signature_parity   交付签名判据：门禁与 `verify --profile delivery` 必须一致
                        （True 通过；False / None / 0 / 1 / "true" 都失败）
  2. acceptance_binding 验收指纹与实例不一致 → 门禁必须失败（不是警告）
  3. exploration_delivery 探索记录不能交付（门禁与交付档都失败）
  4. version_history    历史产物按各自构建版本核对：1.x 保留 + 当前升到 2.x 必须通过
  5. identity_conflict  改参数 → 新 Build ID；同 ID 不同指纹 / 同指纹不同产物 → 冲突
  6. cleanup_protection 构建清理必须保护构建输入与已跟踪文件（如模块内的 .s 源码）
  7. incomplete_identity 候选档拒绝：零指纹 / 参数未捕获 / 脏树

用法:
  python3 tools/selftest_tools.py            # 人读输出，失败退出 1
  python3 tools/selftest_tools.py --json     # 机器可读
门禁会把 run_checks() 的结果汇总成 tool_selftest 检查项。
"""

import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import contextlib
import io
import argparse
import struct
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TEMP_DIRS = []


def make_tmp(prefix="selftest-"):
    path = tempfile.mkdtemp(prefix=prefix)
    TEMP_DIRS.append(path)
    return path


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _gate_repo(record, gate):
    """把门禁的仓库根指向一个临时夹具，返回临时目录。"""
    tmp = make_tmp()
    os.makedirs(os.path.join(tmp, "metadata", "modules"))
    json.dump(record, open(os.path.join(tmp, "metadata", "modules", record["module"] + ".json"), "w"))
    gate.REPO = tmp
    return tmp


def _artifact_gate_rejects_missing_submodule():
    """行为判据：`artifact_gate.repo_head()` 只接受"自己就是仓库根"的目录。

    以前这里是 `"--show-toplevel" in 源码`；审计把那段比较包进 `if False:` 后本判据仍报 OK
    （AUD-032）——文本匹配守不住行为。现在直接调用被守护的函数：
    * 正例：临时根是独立仓库 → 返回 sha；
    * 反例：临时根位于另一个仓库内部（子模块未检出时的真实形态）→ 必须 SystemExit。
    """
    import tempfile
    spec = importlib.util.spec_from_file_location("ag_under_test", REPO / "tools" / "artifact_gate.py")
    gate_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate_mod)
    outer = pathlib.Path(tempfile.mkdtemp(prefix="ag-guard-"))
    subprocess.run(["git", "-C", str(outer), "init", "-q"], check=False)
    (outer / "marker").write_text("x\n")
    for args in (["add", "-A"],
                 ["-c", "user.name=t", "-c", "user.email=t@example.invalid",
                  "-c", "commit.gpgsign=false", "commit", "-qm", "init"]):
        subprocess.run(["git", "-C", str(outer)] + args, check=True)
    inner = outer / "KernelPatch"
    inner.mkdir()
    ok_positive = len(gate_mod.repo_head(outer)) == 40          # 独立仓库可用
    try:
        gate_mod.repo_head(inner)                              # 子模块未检出：必须拒绝
        rejected = False
    except SystemExit:
        rejected = True
    return ok_positive and rejected


def _schema_repo(record, gate):
    """元数据门禁夹具：合法 identity.json（去掉 docs 路径）+ 模块记录 + 可解析的提交标识。

    远程（CI）副本不含 metadata/（该目录被 gitignore）：这种情况下本夹具没有输入，
    由调用方记为 SKIP 而不是崩掉整份自检。
    """
    source = REPO / "metadata" / "identity.json"
    if not source.is_file():
        raise FileNotFoundError(f"缺少 {source}（远程副本不含本地元数据）")
    tmp = make_tmp()
    os.makedirs(os.path.join(tmp, "metadata", "modules"))
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload.pop("docs", None)
    json.dump(payload, open(os.path.join(tmp, "metadata", "identity.json"), "w"))
    env = ["-c", "user.name=F", "-c", "user.email=f@example.invalid", "-c", "commit.gpgsign=false"]
    shas = []
    for sub in ("", "KernelPatch"):
        repo = os.path.join(tmp, sub)
        os.makedirs(repo, exist_ok=True)
        subprocess.run(["git", "-C", repo, "init", "-q"], check=True, capture_output=True)
        open(os.path.join(repo, "f.txt"), "w").write("x")
        subprocess.run(["git", "-C", repo, "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", repo] + env + ["commit", "-qm", "i"], check=True, capture_output=True)
        shas.append(subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip())
    if record is not None:
        json.dump(record, open(os.path.join(tmp, "metadata", "modules", record["module"] + ".json"), "w"))
    gate.REPO = tmp
    return tmp, shas[0], shas[1]


def _sample_entry(identity):
    """独立临时仓库夹具：无需本地产物、历史提交或签名密钥。"""
    root = Path(make_tmp("selftest-identity-"))
    (root / "mod").mkdir()
    (root / "mod" / "Makefile").write_text("MYKPM_VERSION := 1.0\n")
    for command in (["init", "-q"], ["add", "."],
                    ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]):
        subprocess.run(["git", "-C", str(root)] + command, check=True, capture_output=True)
    identity.REPO = root
    commit = identity.git(["rev-parse", "HEAD"], cwd=root)
    digest = identity.sha256_file(root / "mod" / "Makefile")
    tree = identity.source_tree_sha256_from_files([("mod/Makefile", digest)])
    flags = identity.sha256_bytes(b"fixture compiler arguments")
    bid, fp = identity.build_id_of("mod", "1.0", "base", tree, "fixture", commit, flags)
    artifact = root / "out.kpm"
    artifact.write_bytes(b"fixture artifact bytes")
    entry = {"module": "mod", "version": "1.0", "variant": "base", "kind": "candidate",
             "source_dirty": False, "source_commit": commit, "kernelpatch_commit": commit,
             "build_id": bid, "instance_id": bid + "#1", "toolchain": "fixture",
             "fingerprint_sha256": fp, "source_tree_sha256": tree,
             "sources": [{"path": "mod/Makefile", "sha256": digest, "blob_sha256": digest}],
             "recipe": {"captured": True, "returncode": 0, "dry_run_sha256": flags,
                        "compiler_sha256": identity.sha256_bytes(b"fixture compiler")},
             "artifacts": [{"name": "out.kpm", "path": "out.kpm", "sha256": identity.sha256_file(artifact)}],
             "build_transaction": {"source_commit": commit, "source_tree_sha256": tree,
                                   "kernelpatch_commit": commit, "recipe_sha256": flags,
                                   "input_unchanged": True, "returncode": 0}}
    return entry


def _binding(entry, signature_verified, note="fixture"):
    return {
        "instance_id": entry["instance_id"], "build_id": entry["build_id"],
        "source_commit": entry["source_commit"], "fingerprint_sha256": entry["fingerprint_sha256"],
        "delivery_commit": entry["source_commit"],
        "artifacts": {a["name"]: a["sha256"] for a in entry["artifacts"]},
        "signature_verified": signature_verified, "signature_note": note,
        "bound_by": "selftest", "bound_at": "fixture",
    }


def _elf64_with_symtab(path, symbols):
    """生成只含 `.text/.symtab/.strtab/.shstrtab` 的最小 ELF64，供 `kpm_kfunc_binding` 夹具使用。

    `symbols` 为 `(name, st_shndx, st_info)`：`st_shndx == 0` 表示 UND，非 0 表示 DEF。
    """
    def align(n, a=8):
        return (n + a - 1) // a * a

    shstr = b"\x00"
    name_off = {}
    for sec in (".text", ".symtab", ".strtab", ".shstrtab"):
        name_off[sec] = len(shstr)
        shstr += sec.encode() + b"\x00"

    strtab = b"\x00"
    entries = []
    for name, shndx, info in symbols:
        entries.append((len(strtab), info, shndx))
        strtab += name.encode() + b"\x00"

    text = b"\x00\x00\x00\x00"
    symtab = b"".join(struct.pack("<IBBHQQ", off, info, 0, shndx, 0, 0)
                      for off, info, shndx in entries)

    off_text = 64
    off_symtab = align(off_text + len(text))
    off_strtab = off_symtab + len(symtab)
    off_shstr = off_strtab + len(strtab)
    shoff = align(off_shstr + len(shstr))

    shdrs = []

    def sh(name, typ, flags, offset, size, link=0, info=0, entsize=0):
        shdrs.append(struct.pack("<IIQQQQIIQQ", name, typ, flags, 0, offset, size, link, info, 8, entsize))

    sh(0, 0, 0, 0, 0)
    sh(name_off[".text"], 1, 6, off_text, len(text))
    sh(name_off[".symtab"], 2, 0, off_symtab, len(symtab), link=3, info=1, entsize=24)
    sh(name_off[".strtab"], 3, 0, off_strtab, len(strtab))
    sh(name_off[".shstrtab"], 3, 0, off_shstr, len(shstr))

    data = bytearray(shoff + 64 * len(shdrs))
    data[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    data[16:64] = struct.pack("<HHIQQQIHHHHHH", 1, 183, 1, 0, 0, shoff, 0,
                              64, 0, 0, 64, len(shdrs), 4)
    data[off_text:off_text + len(text)] = text
    data[off_symtab:off_symtab + len(symtab)] = symtab
    data[off_strtab:off_strtab + len(strtab)] = strtab
    data[off_shstr:off_shstr + len(shstr)] = shstr
    for index, header in enumerate(shdrs):
        data[shoff + 64 * index: shoff + 64 * (index + 1)] = header
    open(path, "wb").write(bytes(data))


def _kfunc_binding_cases(gate):
    """G/K1 回归：KP 填充槽（`kf_mem*`）为 DEF 必须失败，UND 必须通过，隔离件不得再报。

    2026-11-17 实例：1.0.12 的 `kf_memset` 因缺 `extern` 落进模块 `.bss`，KP 不填充 ⇒ 任何内核都装不上，
    而身份核验仍 0 问题。判据以产物符号表为准，这里用最小 ELF64 夹具把正反两面钉住。
    """
    def run(files, quarantine=None):
        tmp = make_tmp()
        os.makedirs(os.path.join(tmp, "artifacts", "fixture"), exist_ok=True)
        for name, symbols in files.items():
            _elf64_with_symtab(os.path.join(tmp, "artifacts", "fixture", name), symbols)
        if quarantine:
            os.makedirs(os.path.join(tmp, "metadata"), exist_ok=True)
            json.dump({"quarantined": [{"path": p, "reason": "fixture", "issue": "TST-FIXTURE"} for p in quarantine]},
                      open(os.path.join(tmp, "metadata", "quarantine.json"), "w"))
        previous = gate.REPO
        gate.REPO = tmp
        try:
            rep = gate.Report()
            gate.check_kfunc_binding(rep)
            return rep
        finally:
            gate.REPO = previous

    und = [("kf_memset", 0, 0x10), ("kf_memcpy", 0, 0x10), ("kf_schedule", 1, 0x10)]
    defined = [("kf_memset", 1, 0x11)]
    good = run({"und.kpm": und})
    bad = run({"def.kpm": defined})
    hidden = run({"def.kpm": defined}, quarantine=["artifacts/fixture/def.kpm"])
    return {
        "und_passes": not good.failures,
        "def_fails": bool(bad.failures),
        "other_kf_def_ok": not good.failures,       # 夹具里 kf_schedule 是 DEF，属允许形态
        "quarantine_skips": not hidden.failures and bool(hidden.checks),
    }


def _run_checks():
    """返回 [(名称, 是否通过, 说明)]；不写任何仓库文件（只用临时目录）。"""
    results = []
    identity = load("selftest_identity", REPO / "tools" / "identity.py")
    gate = load("selftest_gate", REPO / "tools" / "check_repository.py")
    builder = load("selftest_builder", REPO / "tools" / "build_candidate.py")

    # 1) 签名判据一致性
    entry = _sample_entry(identity)
    gate.load_identity_module = lambda: identity
    # 签名枚举测试只模拟校验后端；另用真实无签名提交检查复验拒绝路径。
    real_signature_status = identity.signature_status
    identity.signature_status = lambda sha: (True, "fixture verifier")
    mismatches = []
    for value in (True, False, None, 0, 1, "true"):
        _gate_repo({"module": "re_kernel", "builds": [entry],
                    "deliveries": [_binding(entry, value)]}, gate)
        rep = gate.Report()
        gate.check_delivery_binding(rep)
        gate_ok = not rep.failures
        verify_res = identity.verify_build(entry, profile="delivery",
                                           deliveries=[_binding(entry, value)])
        verify_ok = not verify_res["problems"]
        if gate_ok != verify_ok:
            mismatches.append(f"{value!r}: 门禁{'PASS' if gate_ok else 'FAIL'} vs "
                              f"交付档{'PASS' if verify_ok else 'FAIL'}")
        if value is True and not (gate_ok and verify_ok):
            mismatches.append("True 应当通过")
        if value is not True and (gate_ok or verify_ok):
            mismatches.append(f"{value!r} 应当失败")
    results.append(("signature_parity", not mismatches, "; ".join(mismatches) or "6 种取值两处判据一致"))

    # 1b) 配方指纹与工具链路径解耦（AUD-046）：同一编译器字节、两种安装根 ⇒ v2 哈希相同，
    #     历史口径（含绝对路径）仍各自不同，且 verify 的比较函数两种口径都接受。
    try:
        import tempfile as _tempfile
        real_tc = os.environ.get("AARCH64_NONE_ELF_DIR") or str(Path.home() / "tools" / "aarch64-none-elf")
        roots, caps = [], {}
        if os.path.isdir(real_tc):
            base = _tempfile.mkdtemp(prefix="aud046-")
            TEMP_DIRS.append(base)
            saved = os.environ.get("AARCH64_NONE_ELF_DIR")
            # `_sample_entry()` 会把 identity.REPO 指向临时夹具仓库且不还原；
            # 本夹具要在真实仓库上跑 make -n，必须显式指回并复原。
            saved_repo = identity.REPO
            identity.REPO = REPO
            for tag in ("A", "B"):
                root = os.path.join(base, "tc-" + tag)
                os.makedirs(root, exist_ok=True)
                os.symlink(os.path.join(real_tc, "bin"), os.path.join(root, "bin"))
                roots.append(root)
                os.environ["AARCH64_NONE_ELF_DIR"] = root
                caps[tag] = identity.capture_build_recipe("make -C hosts_redirect all")
            identity.REPO = saved_repo
            if saved is None:
                os.environ.pop("AARCH64_NONE_ELF_DIR", None)
            else:
                os.environ["AARCH64_NONE_ELF_DIR"] = saved
            v2_same = caps["A"].get("dry_run_sha256_v2") == caps["B"].get("dry_run_sha256_v2")
            legacy_diff = caps["A"].get("dry_run_sha256") != caps["B"].get("dry_run_sha256")
            # 历史兼容：旧记录（legacy 值）在同环境下重算仍能命中
            legacy_hit = identity.recipe_hash_matches({"dry_run_sha256": caps["A"].get("dry_run_sha256")}, caps["A"])
            v2_hit = identity.recipe_hash_matches({"dry_run_sha256": caps["A"].get("dry_run_sha256_v2")}, caps["A"])
            results.append(("recipe_path_free",
                            bool(v2_same and legacy_diff and legacy_hit and v2_hit),
                            f"v2 相同={v2_same}；历史口径随路径变化={legacy_diff}；两种记录都能命中={legacy_hit}/{v2_hit}"))
        else:
            results.append(("recipe_path_free", None, "本机无 aarch64-none-elf 工具链，跳过"))
    except Exception as exc:            # 夹具自身异常必须显式失败，不能静默跳过
        results.append(("recipe_path_free", False, f"夹具异常: {exc}"))

    # 2) 验收指纹不一致 → 门禁失败
    bad_entry = dict(entry)
    _gate_repo({"module": "re_kernel", "builds": [bad_entry],
                "acceptance": {"instance_id": entry["instance_id"], "source_commit": entry["source_commit"],
                               "fingerprint_sha256": "0" * 64,
                               "artifacts": {a["name"]: a["sha256"] for a in entry["artifacts"]},
                               "accepted_by": "selftest", "accepted_at": "fixture"}}, gate)
    rep = gate.Report()
    gate.check_acceptance(rep)
    results.append(("acceptance_binding", bool(rep.failures), "; ".join(rep.failures) or "未失败（异常）"))

    # 3) 探索记录不能交付
    exploration = dict(entry)
    exploration["kind"] = "exploration"
    _gate_repo({"module": "re_kernel", "builds": [exploration],
                "deliveries": [_binding(exploration, True)]}, gate)
    rep = gate.Report()
    gate.check_delivery_binding(rep)
    verify_res = identity.verify_build(exploration, profile="delivery",
                                       deliveries=[_binding(exploration, True)])
    ok = bool(rep.failures) and bool(verify_res["problems"])
    results.append(("exploration_delivery", ok,
                    "两处都失败" if ok else f"门禁={'FAIL' if rep.failures else 'PASS'} "
                                            f"交付档={'FAIL' if verify_res['problems'] else 'PASS'}"))

    # 4) 版本历史：1.x 保留 + 当前 2.x
    record = {
        "module": "mod", "version_declared": "2.0", "version_sources": {"makefile": "2.0", "readme_heading": "2.0"},
        "builds": [
            {"instance_id": "b1", "version": "1.0",
             "artifacts": [{"name": "a.kpm", "embedded": {"name": "mod", "version": "1.0"}}]},
            {"instance_id": "b2", "version": "2.0",
             "artifacts": [{"name": "b.kpm", "embedded": {"name": "mod", "version": "2.0"}}]},
        ],
    }
    tmp = _gate_repo(record, gate)
    os.makedirs(os.path.join(tmp, "mod"))
    open(os.path.join(tmp, "mod", "Makefile"), "w").write("MYKPM_VERSION := 2.0\n")
    rep = gate.Report()
    gate.check_version_consistency(rep)
    ok_bump = not rep.failures
    bad = json.loads(json.dumps(record))
    bad["builds"][0]["artifacts"][0]["embedded"]["version"] = "1.5"
    tmp_bad = _gate_repo(bad, gate)
    os.makedirs(os.path.join(tmp_bad, "mod"), exist_ok=True)
    open(os.path.join(tmp_bad, "mod", "Makefile"), "w").write("MYKPM_VERSION := 2.0\n")
    rep_bad = gate.Report()
    gate.check_version_consistency(rep_bad)
    ok = ok_bump and bool(rep_bad.failures)
    results.append(("version_history", ok,
                    f"升级通过={ok_bump}，产物与自身版本不符被拒={bool(rep_bad.failures)}"))

    # 4a2) 配套 CHANGELOG 首条：按已交付口吻写，会话期措辞被拒
    def changelog_case(body):
        rec = {"module": "clmod", "version_declared": "3.0", "version_sources": {"makefile": "3.0"}}
        tmp = _gate_repo(rec, gate)
        os.makedirs(os.path.join(tmp, "clmod", "module"), exist_ok=True)
        open(os.path.join(tmp, "clmod", "Makefile"), "w").write("MYKPM_VERSION := 3.0\n")
        open(os.path.join(tmp, "clmod", "module", "module.prop"), "w").write("version=v3.0\n")
        open(os.path.join(tmp, "clmod", "module", "CHANGELOG.md"), "w").write(
            "## v3.0\n\n" + body + "\n\n## v2.0\n\n- 旧条目\n")
        rep = gate.Report()
        gate.check_version_consistency(rep)
        return not rep.failures

    changelog_cases = {
        "已交付口吻通过": changelog_case("- 同步上游 3.0 用户态工具与 WebUI。"),
        "待发布被拒": not changelog_case("- 待发布，合并改动。"),
        "本轮被拒": not changelog_case("- 本轮新增 CLI 迁移。"),
        "旧条目不牵连": changelog_case("- 同步上游 3.0。") and True,
    }
    results.append(("changelog_release_wording", all(changelog_cases.values()), str(changelog_cases)))

    # 4b) 版本声明滞后 vs 事实矛盾：滞后只在提示（交接前在途），矛盾必须失败
    def version_case(declared, makefile, build_versions):
        record = {"module": "vermod", "version_declared": declared,
                  "version_sources": {"makefile": declared, "readme_heading": declared},
                  "builds": [{"instance_id": f"b{i}", "version": v,
                              "artifacts": [{"name": f"a{i}.kpm", "embedded": {"name": "vermod", "version": v}}]}
                             for i, v in enumerate(build_versions)]}
        tmp = _gate_repo(record, gate)
        os.makedirs(os.path.join(tmp, "vermod"), exist_ok=True)
        open(os.path.join(tmp, "vermod", "Makefile"), "w").write(f"MYKPM_VERSION := {makefile}\n")
        rep = gate.Report()
        gate.check_version_consistency(rep)
        return not rep.failures

    version_cases = {
        "源码升版、声明滞后（在途）通过": version_case("2.0", "3.0", ["2.0"]),
        "声明高于源码被拒": not version_case("3.0", "2.0", ["2.0"]),
        "新版本已登记构建却未同步声明被拒": not version_case("3.0", "4.0", ["3.0", "4.0"]),
    }
    results.append(("version_declared_lag", all(version_cases.values()), str(version_cases)))

    # 5) 身份冲突判定
    tree = "267bfa1c2efcc7548b89d631d4952defaf7161fe8d33efb6db75fdc9b648f90f"
    id_a, fp_a = identity.build_id_of("re_kernel", "8.0.0", "base", tree, "tag", "b51197aaba8f", "aaaa")
    id_b, fp_b = identity.build_id_of("re_kernel", "8.0.0", "base", tree, "tag", "b51197aaba8f", "bbbb")
    existing = [{"build_id": id_a, "fingerprint_sha256": fp_a,
                 "artifacts": [{"name": "x.kpm", "sha256": "1" * 64}]}]
    same_id_diff_fp = identity.conflict_reason(existing, {"build_id": id_a, "fingerprint_sha256": fp_b,
                                                         "artifacts": [{"name": "x.kpm", "sha256": "1" * 64}]})
    same_fp_diff_art = identity.conflict_reason(existing, {"build_id": id_b, "fingerprint_sha256": fp_a,
                                                          "artifacts": [{"name": "x.kpm", "sha256": "2" * 64}]})
    ok = id_a != id_b and bool(same_id_diff_fp) and bool(same_fp_diff_art)
    results.append(("identity_conflict", ok,
                    f"参数变化换 ID={id_a != id_b}，同 ID 不同指纹被拒={bool(same_id_diff_fp)}，"
                    f"同指纹不同产物被拒={bool(same_fp_diff_art)}"))

    # 6) 清理保护
    tmp = Path(make_tmp(prefix="selftest-clean-"))
    for name in ("helper.s", "main.o", "out.kpm", "gen.s"):
        (tmp / name).write_text(name)
    to_move, skipped = builder.plan_cleanup(tmp, {"helper.s"})
    moved = {p.name for p in to_move}
    ok = skipped == ["helper.s"] and "helper.s" not in moved and {"main.o", "out.kpm"}.issubset(moved)
    results.append(("cleanup_protection", ok, f"移动={sorted(moved)} 保护={skipped}"))

    # 7) 不完整身份在候选档被拒
    cases = {}
    tampered = dict(entry, fingerprint_sha256="0" * 64)
    cases["零指纹"] = bool(identity.verify_build(tampered, profile="candidate")["problems"])
    no_recipe = dict(entry, recipe={"captured": False, "note": "fixture"})
    cases["参数未捕获"] = bool(identity.verify_build(no_recipe, profile="candidate")["problems"])
    dirty = dict(entry, source_dirty=True)
    cases["脏树"] = bool(identity.verify_build(dirty, profile="candidate")["problems"])
    results.append(("incomplete_identity", all(cases.values()), str(cases)))

    # 9) 镜像不含 kallsyms → SKIP（不是 FAIL）
    harness_dir = REPO / "kernel_img" / "offset_harness"
    sys.path.insert(0, str(harness_dir))
    try:
        import importlib
        runner = importlib.import_module("run")
        kernel_image = importlib.import_module("kernel_image")
        blank = kernel_image.KernelImage(b"\x00" * 0x1000, "<fixture>")
        out_dir = Path(make_tmp(prefix="selftest-skip-"))
        ks, source, notes = runner.select_symbols("fixture", blank, [], out_dir)
        ok = ks is None and source == "no-kallsyms"
        detail = f"select_symbols -> {source!r}（应为 'no-kallsyms'）"
    except Exception as exc:
        ok, detail = False, f"无法验证: {exc}"
    finally:
        if str(harness_dir) in sys.path:
            sys.path.remove(str(harness_dir))
    results.append(("harness_no_kallsyms_skip", ok, detail))

    # 10) 冻结检查的枚举与分类（AUD-014 回归）
    freeze = load("selftest_freeze", REPO / "tools" / "freeze_check.py")
    cases = {
        "模块源码未跟踪": freeze.classify_untracked(["fixture_module/main.c"], {"fixture_module"})[0],
        "运行期锁文件未忽略": freeze.classify_untracked(["metadata/modules/.re_kernel.lock"], set())[0],
        "流程文件未跟踪": freeze.classify_untracked(["docs/new.md"], set())[0],
        "白名单外路径": freeze.classify_untracked(["weird_top/data.bin"], set())[0],
    }
    expect = {"模块源码未跟踪": "模块源码", "运行期锁文件未忽略": "运行期文件",
              "流程文件未跟踪": "流程/源码", "白名单外路径": "白名单"}
    bad = [name for name, blocking in cases.items() if not blocking or expect[name] not in blocking[0]]
    lock_body = (REPO / "tools" / "identity.py").read_text(encoding="utf-8").split("def module_lock")[1][:400]
    lock_outside_metadata = '"local"' in lock_body
    gitignore = (REPO / ".gitignore").read_text(encoding="utf-8")
    ok = not bad and lock_outside_metadata and "*.lock" in gitignore
    results.append(("freeze_check_classification", ok,
                    f"分类错误={bad or '无'}；锁文件在 local/={lock_outside_metadata}；"
                    f".gitignore 含 *.lock={'*.lock' in gitignore}"))

    # 12) Tester 脚本：看门狗返回码不得被管道吞掉（T7/T8 回归）+ C4 基线在场
    run_test = (REPO / "Tester" / "tools" / "run_test.sh").read_text(encoding="utf-8")
    preflight = (REPO / "Tester" / "tools" / "preflight.sh").read_text(encoding="utf-8")
    selftest_sh = (REPO / "Tester" / "tools" / "selftest_scripts.sh").read_text(encoding="utf-8")
    def _real_pipe(line):
        # `||` / `|&` 不是管道；只有真正的 `| cmd` 才会吞掉看门狗返回码
        return "|" in line.replace("||", "").replace("|&", "")

    piped_watchdog = [ln.strip() for ln in run_test.splitlines()
                      if "run_to" in ln and _real_pipe(ln) and not ln.strip().startswith("#")]
    checks = {
        "timed_out 双保险": "timed_out()" in run_test and "-ge 128" in run_test,
        "无 run_to 管道": not piped_watchdog,
        # 基线四项必须出现在可执行行里（注释不算），键按实际代码形态匹配。
        # 子模块未检出时不得回落父仓写身份（AUD-030/032）：这里跑真实行为，不 grep 字符串。
        "artifact_gate 子模块守卫": _artifact_gate_rejects_missing_submodule(),
        "C4 基线四项": all(any(needle in line and not line.strip().startswith("#")
                               for line in preflight.splitlines())
                           for needle in ("random/boot_id", "/proc/uptime", "/sys/fs/pstore", "kpm")),
        "无响应→90 回归": ("escalate \"连续 ${OBS_UNRESP}" in run_test and "timed_out \"$rc\"" in run_test
                             and re.search(r"exit 90\b", run_test) is not None
                             and 'check_rc "run_test/设备无响应" 90' in selftest_sh),
    }
    ok = all(checks.values())
    results.append(("tester_watchdog_semantics", ok,
                    "; ".join(f"{k}={'OK' if v else '缺失'}" for k, v in checks.items())
                    + (f"; 管道行={piped_watchdog[:1]}" if piped_watchdog else "")))

    # 13) 真实无签名提交必须被复验拒绝，即使记录写着 true。
    identity.signature_status = real_signature_status
    refused = bool(identity.delivery_problems(entry, _binding(entry, True)))
    identity.signature_status = lambda sha: (True, "fixture verifier")
    results.append(("signature_reverification", refused, "真实无签名临时提交被拒"))

    # 14) 祖先关系不够：后续提交修改模块输入或增加文件必须拒绝。
    root = identity.REPO
    (root / "mod" / "extra.h").write_text("fixture added input\n")
    subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture", "-c",
                    "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                    "commit", "-qm", "changed input"], check=True, capture_output=True)
    changed = identity.git(["rev-parse", "HEAD"], cwd=root)
    binding = dict(_binding(entry, True), delivery_commit=changed)
    refused = bool(identity.delivery_problems(entry, binding))
    bad_source = dict(_binding(entry, True), source_commit=changed)
    refused_source = bool(identity.delivery_problems(entry, bad_source))
    # 14b) 压平历史：交付提交与源码提交无祖先关系，但内容逐字节一致 → 接受（只记录 source_ancestor）
    # 显式带作者身份并用 strict：CI 容器里没有全局 git 配置，之前 commit-tree 静默失败、返回空串，
    # 断言因此在本机通过、在 Linux 上失败（2026-11-10 act 实测）。
    ident = ["-c", "user.name=selftest", "-c", "user.email=selftest@example.invalid", "-c", "commit.gpgsign=false"]
    tree = identity.git(["rev-parse", f"{entry['source_commit']}^{{tree}}"], cwd=root, strict=True)
    flat = identity.git(ident + ["commit-tree", tree, "-m", "flattened export"], cwd=root, strict=True)
    flat_binding = dict(_binding(entry, True), delivery_commit=flat)
    problems = identity.delivery_problems(entry, flat_binding)
    accepted = not problems and flat_binding.get("source_ancestor") is False
    results.append(("delivery_flattened_history", refused and refused_source and accepted,
                    f"新增输入被拒={refused}，伪造源码绑定被拒={refused_source}，"
                    f"内容一致但非祖先被接受={accepted}"))

    # 14c) DEV-031：模块目录在两侧都不存在时，两次查询失败不得被当成「内容相等」
    ghost = dict(entry, module="ghost_mod")
    ghost_problems = identity.delivery_problems(ghost, _binding(ghost, True))
    ghost_rejected = any("不存在模块目录" in p for p in ghost_problems)
    results.append(("delivery_missing_module", ghost_rejected,
                    f"缺模块被拒={ghost_rejected}；{ghost_problems[:1]}"))

    # 14d) 交接清单 schema：候选清单用 builds[]，只交派生件的清单用 binary_ports[]；
    #      两者都必须带 module/handoff_by/handoff_at，且 payload 不得为空
    import tempfile as _tf
    tmp = Path(_tf.mkdtemp())
    hod = tmp / "Developer" / "reports" / "handoffs"
    hod.mkdir(parents=True)
    base = {"module": "mod", "handoff_by": "Developer", "handoff_at": "2026-01-01T00:00:00Z"}
    (hod / "candidate.json").write_text(json.dumps(dict(base, builds=[{"instance_id": "x"}])), encoding="utf-8")
    (hod / "ports.json").write_text(json.dumps(dict(base, binary_ports=[{"derived": {"name": "a.kpm"}}])), encoding="utf-8")
    saved = gate.REPO
    gate.REPO = str(tmp)
    rep_ok = gate.Report()
    gate.check_developer_artifacts(rep_ok)
    positives_ok = not rep_ok.failures and not rep_ok.warnings
    # 负例：缺 handoff_by/handoff_at，且 payload 为空 → 必须拒绝
    (hod / "bad.json").write_text(json.dumps({"module": "mod", "builds": []}), encoding="utf-8")
    rep_bad = gate.Report()
    gate.check_developer_artifacts(rep_bad)          # 该判据为软判据：缺字段报 WARN
    negative_rejected = bool(rep_bad.warnings or rep_bad.failures)
    gate.REPO = saved
    results.append(("handoff_payload_schema", positives_ok and negative_rejected,
                    f"候选与派生件清单被接受={positives_ok}，缺字段/空 payload 被提示={negative_rejected}"))

    # 14e) 交接登记完整性：交接里的每条记录（实例、派生 sha+目标）必须已在模块元数据登记；
    #      同一份派生字节服务多个目标时，按 sha 去重而漏掉目标身份必须被判失败。
    tmp = Path(_tf.mkdtemp())
    hod = tmp / "Developer" / "reports" / "handoffs"
    md = tmp / "metadata" / "modules"
    hod.mkdir(parents=True)
    md.mkdir(parents=True)
    shared = "a" * 64
    handoff_payload = {"module": "mod", "handoff_by": "Developer", "handoff_at": "2026-01-01T00:00:00Z",
                       "builds": [{"instance_id": "inst-1"}],
                       "binary_ports": [{"derived": {"name": "a.kpm", "sha256": shared}, "target": {"target": "T1"}},
                                        {"derived": {"name": "a.kpm", "sha256": shared}, "target": {"target": "T2"}}]}
    (hod / "h.json").write_text(json.dumps(handoff_payload), encoding="utf-8")
    (md / "mod.json").write_text(json.dumps({"builds": [{"instance_id": "inst-1"}],
        "binary_ports": [{"derived": {"name": "a.kpm", "sha256": shared}, "target": {"target": "T1"}},
                         {"derived": {"name": "a.kpm", "sha256": shared}, "target": {"target": "T2"}}]}), encoding="utf-8")
    saved = gate.REPO
    gate.REPO = str(tmp)
    rep_ok = gate.Report()
    gate.check_handoff_registration(rep_ok)
    registered_ok = not rep_ok.failures
    # 负例：共享字节的第二个目标身份未登记 → 必须失败
    (md / "mod.json").write_text(json.dumps({"builds": [{"instance_id": "inst-1"}],
        "binary_ports": [{"derived": {"name": "a.kpm", "sha256": shared}, "target": {"target": "T1"}}]}), encoding="utf-8")
    rep_bad = gate.Report()
    gate.check_handoff_registration(rep_bad)     # 软判据：命中进 WARN
    gap_detected = bool(rep_bad.warnings or rep_bad.failures)
    gate.REPO = saved
    results.append(("handoff_registration", registered_ok and gap_detected,
                    f"完整登记通过={registered_ok}，共享字节漏登记目标身份被拒={gap_detected}"))

    # 14f) DEV-038：CI 选择摘要只排除**顶层**子模块；含嵌套子模块的父项目必须保留
    tmp = Path(_tf.mkdtemp())
    (tmp / "top_mod").mkdir(parents=True)
    (tmp / "parent_mod").mkdir(parents=True)
    (tmp / "parent_mod" / "nested").mkdir(parents=True)
    (tmp / "parent_mod" / "Makefile").write_text("all:\n\t@true\n", encoding="utf-8")
    (tmp / ".gitmodules").write_text(
        '[submodule "top_mod"]\n\tpath = top_mod\n\turl = x\n'
        '[submodule "parent_mod/nested"]\n\tpath = parent_mod/nested\n\turl = y\n', encoding="utf-8")
    saved = gate.REPO
    gate.REPO = str(tmp)
    subs = gate.submodule_paths()
    top_excluded = "top_mod" in subs
    parent_kept = "parent_mod" not in subs
    gate.REPO = saved
    results.append(("ci_submodule_selection", top_excluded and parent_kept,
                    f"顶层子模块被排除={top_excluded}，含嵌套子模块的父项目保留={parent_kept}"))

    # 14g) 产物「有意不保留」：artifact_state=not-retained 只告警；未登记的缺失仍判失败
    ghost_art = {"name": "x.kpm", "path": "artifacts/definitely-absent/x.kpm", "sha256": "b" * 64, "size": 1}
    _gate_repo({"module": "modx", "builds": [dict(entry, artifacts=[ghost_art], artifact_state="not-retained")]}, gate)
    rep_ok = gate.Report()
    gate.check_identity_hashes(rep_ok, strict=True)
    retained_ok = not rep_ok.failures
    _gate_repo({"module": "modx", "builds": [dict(entry, artifacts=[ghost_art])]}, gate)
    rep_bad = gate.Report()
    gate.check_identity_hashes(rep_bad, strict=True)
    absent_fails = bool(rep_bad.failures)
    results.append(("artifact_not_retained", retained_ok and absent_fails,
                    f"有意不保留只告警={retained_ok}，未登记缺失仍失败={absent_fails}"))

    # 15) 缺失/伪布尔值、缺事务、探索对象在候选档不能通过。
    cases = []
    for captured in (None, 0, 1, "true"):
        recipe = dict(entry["recipe"], captured=captured)
        cases.append(bool(identity.verify_build(dict(entry, recipe=recipe), profile="candidate")["problems"]))
    for returncode in (None, False, 1):
        recipe = dict(entry["recipe"], returncode=returncode)
        cases.append(bool(identity.verify_build(dict(entry, recipe=recipe), profile="candidate")["problems"]))
    for dirty in (None, 0, "false"):
        cases.append(bool(identity.verify_build(dict(entry, source_dirty=dirty), profile="candidate")["problems"]))
    for bad in (dict(entry, build_transaction=None), dict(entry, kind="exploration")):
        cases.append(bool(identity.verify_build(bad, profile="candidate")["problems"]))
    results.append(("candidate_strict_fields", all(cases), f"{sum(cases)}/{len(cases)} 非法身份被拒"))

    # 17) record 只追加 builds，保持维护者字段与旧实例原样。
    module_dir = root / "mod"
    module_dir.joinpath("mod_1.0.kpm").write_bytes(b"fixture bytes")
    record = {"module": "mod", "status": "accepted", "version_declared": "old",
              "version_sources": {"makefile": "old"}, "builds": [entry],
              "audits": [{"verdict": "fixture"}], "issues": []}
    (root / "metadata" / "modules").mkdir(parents=True)
    (root / "metadata" / "modules" / "mod.json").write_text(json.dumps(record))
    identity.artifact_facts = lambda path: {"name": path.name, "sha256": identity.sha256_file(path)}
    identity.capture_build_recipe = lambda *args: dict(entry["recipe"])
    identity.build_entry = lambda *args, **kwargs: dict(entry, build_id="fixture-new", fingerprint_sha256="a" * 64)
    args = argparse.Namespace(module="mod", variant=None, toolchain="fixture", by="Developer",
                              kind="exploration", build_cmd=None, env=None, extra_input=None,
                              expect_source_tree=None, handoff=None, new_instance=True, no_archive=True)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = identity.record_locked(args)
    after = json.loads((root / "metadata" / "modules" / "mod.json").read_text())
    unchanged = all(after[k] == v for k, v in record.items() if k != "builds")
    unchanged = unchanged and after["builds"][:-1] == record["builds"] and len(after["builds"]) == 2
    results.append(("record_write_scope", rc == 0 and unchanged, "维护者字段与旧实例保持一致"))

    # 17b) handoff 只记录构建者；维护者实际导入时登记，旧实例与清单不回写。
    identity.build_entry = lambda *a, **kw: dict(entry, build_id="handoff-provenance",
                                                fingerprint_sha256="c" * 64, recorded_at="fixture-built-time")
    manifest = root / "handoff.json"
    args.handoff = str(manifest)
    args.no_archive = False
    before = (root / "metadata/modules/mod.json").read_bytes()
    with contextlib.redirect_stdout(io.StringIO()):
        identity.record_locked(args)
    handoff = json.loads(manifest.read_text())
    pending = handoff["builds"][0]
    provenance = {"handoff_no_registration": before == (root / "metadata/modules/mod.json").read_bytes(),
                  "builder_only": pending.get("built_by") == "Developer" and pending.get("built_at") == "fixture-built-time"
                                  and "recorded_by" not in pending and "recorded_at" not in pending}
    saved_verify = identity.verify_build
    identity.verify_build = lambda *a, **kw: {"problems": []}  # 本夹具仅核验归属；身份判据由独立用例覆盖。
    raw_manifest = manifest.read_bytes()
    with contextlib.redirect_stdout(io.StringIO()):
        rc = identity.cmd_import_manifest(argparse.Namespace(path=str(manifest), by="维护者"))
    imported = json.loads((root / "metadata/modules/mod.json").read_text())
    current = imported["builds"][-1]
    provenance["maintainer_registers"] = (rc == 0 and current["recorded_by"] == current["imported_by"] == "维护者"
                                          and current["built_by"] == "Developer"
                                          and current["built_at"] == "fixture-built-time")
    provenance["old_entries_preserved"] = imported["builds"][:-1] == json.loads(before)["builds"]
    provenance["manifest_immutable"] = manifest.read_bytes() == raw_manifest
    before = (root / "metadata/modules/mod.json").read_bytes()
    with contextlib.redirect_stdout(io.StringIO()):
        identity.cmd_import_manifest(argparse.Namespace(path=str(manifest), by="another-importer"))
    provenance["duplicate_does_not_reassign"] = before == (root / "metadata/modules/mod.json").read_bytes()
    # 旧格式的生成者迁为 built_by；不信任来件对 recorded_by 的登记声明。
    legacy = json.loads(raw_manifest)
    legacy_entry = legacy["builds"][0]
    legacy_entry["instance_id"] += "-legacy"
    legacy_entry["recorded_by"] = legacy_entry.pop("built_by")
    legacy_entry["recorded_at"] = legacy_entry.pop("built_at")
    legacy_path = root / "handoff-legacy.json"
    legacy_path.write_text(json.dumps(legacy))
    identity.verify_build = lambda *a, **kw: {"problems": ["fixture rejected"]}
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        rc = identity.cmd_import_manifest(argparse.Namespace(path=str(legacy_path), by="维护者"))
    provenance["invalid_no_registration"] = rc == 3 and before == (root / "metadata/modules/mod.json").read_bytes()
    identity.verify_build = lambda *a, **kw: {"problems": []}
    with contextlib.redirect_stdout(io.StringIO()):
        rc = identity.cmd_import_manifest(argparse.Namespace(path=str(legacy_path), by="维护者"))
    legacy_import = json.loads((root / "metadata/modules/mod.json").read_text())["builds"][-1]
    provenance["legacy_producer_preserved"] = (rc == 0 and legacy_import["built_by"] == "Developer"
                                               and legacy_import["recorded_by"] == "维护者")
    identity.verify_build = saved_verify
    results.append(("handoff_registration_actor", all(provenance.values()), str(provenance)))

    # 18) 实际运行统一入口：临时工具链构建两次，归档实例不同，输入变更被拒。
    root = Path(make_tmp("selftest-builder-"))
    for name in ("tools", "mod", "metadata/modules", "KernelPatch"):
        (root / name).mkdir(parents=True)
    for name in ("identity.py", "build_candidate.py"):
        shutil.copy2(REPO / "tools" / name, root / "tools" / name)
    (root / ".gitignore").write_text("*.kpm\nlocal/\nartifacts/\nKernelPatch/\n__pycache__/\n")
    names = b"\x00.shstrtab\x00.kpm.info\x00"
    info = b"name=mod\x00version=1.0\x00"
    elf = bytearray(64 + 3 * 64)
    elf[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", elf, 0x28, 64)
    struct.pack_into("<HHH", elf, 0x3A, 64, 3, 1)
    struct.pack_into("<I", elf, 128, 1)
    struct.pack_into("<QQ", elf, 128 + 0x18, len(elf), len(names))
    struct.pack_into("<I", elf, 192, 11)
    struct.pack_into("<QQ", elf, 192 + 0x18, len(elf) + len(names), len(info))
    (root / "payload.bin").write_bytes(elf + names + info)
    compiler = root / "mock-clang"
    compiler.write_text(f"#!/bin/sh\ncp {root}/payload.bin mod_1.0.kpm\n")
    compiler.chmod(0o755)
    (root / "mod" / "Makefile").write_text(
        f"MYKPM_VERSION := 1.0\nall:\n\t{compiler} -o mod_1.0.kpm\n")
    (root / "metadata/modules/mod.json").write_text(json.dumps({
        "module": "mod", "status": "candidate", "version_declared": "1.0",
        "version_sources": {}, "builds": [], "audits": [], "device_tests": [], "issues": []}))

    def fixture_commit(directory, message):
        subprocess.run(["git", "-C", str(directory), "add", "."], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(directory), "-c", "user.name=Fixture", "-c",
                        "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                        "commit", "--allow-empty", "-qm", message], check=True, capture_output=True)

    for directory in (root, root / "KernelPatch"):
        subprocess.run(["git", "-C", str(directory), "init", "-q"], check=True, capture_output=True)
    (root / "KernelPatch" / "fixture.h").write_text("fixture dependency\n")
    fixture_commit(root / "KernelPatch", "dependency")
    fixture_commit(root, "inputs")
    command = [sys.executable, str(root / "tools/build_candidate.py"), "mod", "--toolchain", "fixture",
               "--extra-input", "payload.bin"]
    first = subprocess.run(command, cwd=root, capture_output=True, text=True)
    fixture_commit(root, "first registration")
    second = subprocess.run(command, cwd=root, capture_output=True, text=True)
    registered = json.loads((root / "metadata/modules/mod.json").read_text())["builds"]
    repeated = (first.returncode == second.returncode == 0 and len(registered) == 2
                and registered[0]["instance_id"] != registered[1]["instance_id"])
    # 新目录完整保留 #1/#2，封存路径与清单逐字一致；旧路径仍可核验，坏字节仍拒绝。
    probe = load("identity_instance_layout", root / "tools/identity.py")
    instance_layout = repeated and all(
        Path(art["path"]).parent == Path("artifacts") / build["instance_id"]
        and json.loads((root / "artifacts" / build["instance_id"] / "MANIFEST.json").read_text())["artifacts"] == build["artifacts"]
        for build in registered for art in build["artifacts"])
    legacy_entry = json.loads(json.dumps(registered[0]))
    legacy_path = root / "artifacts" / legacy_entry["build_id"] / legacy_entry["artifacts"][0]["name"]
    legacy_path.parent.mkdir()
    shutil.copy2(root / legacy_entry["artifacts"][0]["path"], legacy_path)
    legacy_entry["artifacts"][0]["path"] = str(legacy_path.relative_to(root))
    legacy_valid = not probe.verify_build(legacy_entry, profile="candidate")["problems"]
    legacy_path.write_bytes(b"corrupt fixture")
    legacy_bad = bool(probe.verify_build(legacy_entry, profile="candidate")["problems"])
    original_valid = not probe.verify_build(registered[0], profile="candidate")["problems"]
    fixture_commit(root, "second registration")
    compiler.write_text(f"#!/bin/sh\ncp {root}/payload.bin mod_1.0.kpm\nprintf 'generated input' > new.h\n")
    fixture_commit(root, "compiler changes inputs")
    rejected = subprocess.run(command, cwd=root, capture_output=True, text=True)
    unchanged_count = len(json.loads((root / "metadata/modules/mod.json").read_text())["builds"]) == 2
    results.append(("candidate_build_transaction", repeated and rejected.returncode != 0 and unchanged_count
                    and instance_layout and legacy_valid and legacy_bad and original_valid,
                    f"两次构建新实例={repeated}，输入变更拒绝登记={rejected.returncode != 0 and unchanged_count}"
                    + f"，完整实例目录={instance_layout}，旧路径通过={legacy_valid}，坏字节拒绝={legacy_bad}，原件保持={original_valid}"
                    + ("；" + (first.stderr + second.stderr)[-500:] if not repeated else "")))

    # 19) 验收数组逐条核验；历史单项与新增数组同时保留。
    acceptance = {"instance_id": entry["instance_id"], "source_commit": entry["source_commit"],
                  "fingerprint_sha256": entry["fingerprint_sha256"],
                  "artifacts": identity.artifact_map(entry), "accepted_by": "fixture", "accepted_at": "fixture"}
    record = {"module": "mod", "builds": [entry], "acceptance": acceptance,
              "acceptances": [dict(acceptance)]}
    _gate_repo(record, gate)
    good = gate.Report()
    gate.check_acceptance(good)
    record["acceptances"][0]["fingerprint_sha256"] = "0" * 64
    _gate_repo(record, gate)
    bad = gate.Report()
    gate.check_acceptance(bad)
    results.append(("acceptance_append_history", not good.failures and bool(bad.failures),
                    "历史单项与追加数组一起核验，数组中的错误绑定被拒"))

    # 21) 已迁移模块保留历史身份：从冻结提交核对旧注册名，现行模块继续严格同名。
    archived = {"module": "old_mod", "status": "archived", "superseded_by": "new_mod",
                "version_declared": "1.0", "version_sources": {},
                "builds": [{"version": "1.0", "instance_id": "old#1",
                            "sources": [{"path": "old_mod/main.c"}],
                            "artifacts": [{"name": "old.kpm", "embedded": {
                                "name": "old_runtime", "version": "1.0"}}]}]}
    tmp = Path(_gate_repo(archived, gate))
    (tmp / "old_mod").mkdir()
    (tmp / "old_mod/main.c").write_text('KPM_NAME("old_runtime");\n')
    for command in (["init", "-q"], ["add", "old_mod"],
                    ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "-qm", "historical module"]):
        subprocess.run(["git", "-C", str(tmp)] + command, check=True, capture_output=True)
    archived["builds"][0]["source_commit"] = subprocess.check_output(
        ["git", "-C", str(tmp), "rev-parse", "HEAD"], text=True).strip()
    shutil.rmtree(tmp / "old_mod")
    (tmp / "new_mod").mkdir()
    (tmp / "new_mod/Makefile").write_text("MYKPM_VERSION := 2.0\n")
    (tmp / "metadata/modules/new_mod.json").write_text(json.dumps({
        "module": "new_mod", "version_declared": "2.0", "builds": []}))
    def archived_check(value):
        (tmp / "metadata/modules/old_mod.json").write_text(json.dumps(value))
        report = gate.Report()
        gate.check_version_consistency(report)
        return not report.failures
    accepted = archived_check(archived)
    rejected = {}
    for label, mutate in (
        ("错误历史注册名", lambda v: v["builds"][0]["artifacts"][0]["embedded"].update(name="forged")),
        ("历史提交不可读", lambda v: v["builds"][0].update(source_commit="0" * 40)),
        ("缺少替代模块", lambda v: v.update(superseded_by="missing")),
        ("现行模块同名断言", lambda v: v.update(status="candidate")),
    ):
        bad = json.loads(json.dumps(archived))
        mutate(bad)
        rejected[label] = not archived_check(bad)
    (tmp / "old_mod").mkdir()
    rejected["归档目录仍在场"] = not archived_check(archived)
    results.append(("archived_module_name", accepted and all(rejected.values()),
                    f"历史冻结注册名通过={accepted}；反例拒绝={rejected}"))

    # 22) identity_tokens：结构化提交字段必须可解析（本轮 MNT-014 的笔误回归）
    root = Path(make_tmp(prefix="selftest-tokens-"))
    (root / "metadata" / "modules").mkdir(parents=True)
    (root / "KernelPatch").mkdir()
    for repo in (root, root / "KernelPatch"):
        for command in (["init", "-q"], ["add", "-A"],
                        ["-c", "user.name=F", "-c", "user.email=f@example.invalid",
                         "-c", "commit.gpgsign=false", "commit", "-qm", "fixture", "--allow-empty"]):
            subprocess.run(["git", "-C", str(repo)] + command, check=True, capture_output=True)
    main_commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                                 capture_output=True, text=True).stdout.strip()
    kp_commit = subprocess.run(["git", "-C", str(root / "KernelPatch"), "rev-parse", "HEAD"],
                               capture_output=True, text=True).stdout.strip()
    tokens_path = root / "metadata" / "modules" / "token_mod.json"

    def tokens_check(source_commit, kernelpatch_commit):
        tokens_path.write_text(json.dumps({"module": "token_mod", "source_commit": source_commit,
                                           "kernelpatch_commit": kernelpatch_commit}))
        gate.REPO = str(root)
        problems, _checked = gate.identity_token_problems()
        return not problems
    token_cases = {
        "真实提交通过": tokens_check(main_commit, kp_commit),
        "本仓不存在提交被拒": not tokens_check("deadbeef" + "0" * 32, kp_commit),
        "子模块不存在提交被拒": not tokens_check(main_commit, "deadbeef" + "0" * 32),
        "非十六进制被拒": not tokens_check("b51197aba", kp_commit),
    }
    results.append(("identity_tokens", all(token_cases.values()), str(token_cases)))

    # 23) report_versions：原文只追加 + 追加登记 + 索引哈希须为已知版本
    root = Path(make_tmp(prefix="selftest-reportver-"))
    (root / "metadata" / "modules").mkdir(parents=True)
    (root / "Auditor" / "reports").mkdir(parents=True)
    report = root / "Auditor" / "reports" / "r.md"
    report.write_text("base content\n", encoding="utf-8")
    for command in (["init", "-q"], ["add", "-A"],
                    ["-c", "user.name=F", "-c", "user.email=f@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]):
        subprocess.run(["git", "-C", str(root)] + command, check=True, capture_output=True)
    base_commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                                 capture_output=True, text=True).stdout.strip()
    import hashlib as _hashlib
    base_bytes = report.read_bytes()
    base_sha = _hashlib.sha256(base_bytes).hexdigest()
    report.write_text("base content\nappended section\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=F", "-c", "user.email=f@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "append"], check=True, capture_output=True)
    append_commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
    current_bytes = report.read_bytes()
    current_sha = _hashlib.sha256(current_bytes).hexdigest()
    added_sha = _hashlib.sha256(current_bytes[len(base_bytes):]).hexdigest()
    versions_path = root / "metadata" / "modules" / "ver_mod.json"
    good_record = {
        "module": "ver_mod",
        "audits": [{"report": "Auditor/reports/r.md", "report_sha256": current_sha}],
        "report_versions": [{
            "path": "Auditor/reports/r.md",
            "append_only_baseline": {"sha256": base_sha, "size": len(base_bytes), "commit": base_commit},
            "versions": [{"sha256": base_sha, "size": len(base_bytes), "commit": base_commit},
                         {"sha256": current_sha, "size": len(current_bytes), "commit": append_commit,
                          "added_sha256": added_sha, "added_size": len(current_bytes) - len(base_bytes)}]}]}

    def versions_check(record, mutate=None, report_bytes=None):
        report.write_bytes(report_bytes if report_bytes is not None else current_bytes)
        data = json.loads(json.dumps(record))
        if mutate:
            mutate(data)
        versions_path.write_text(json.dumps(data))
        gate.REPO = str(root)
        rep = gate.Report()
        gate.check_report_integrity(rep, strict=True)
        return not rep.failures
    version_cases = {
        "纯追加版本通过": versions_check(good_record),
        "未登记的追加被拒": not versions_check(good_record, lambda r: r["report_versions"][0]["versions"].pop()),
        "改写原文前缀被拒": not versions_check(good_record, report_bytes=b"tampered content\nappended section\n"),
        "索引哈希非已知版本被拒": not versions_check(
            good_record, lambda r: r["audits"][0].update(report_sha256="0" * 64)),
    }
    report.write_bytes(current_bytes)
    results.append(("report_versions", all(version_cases.values()), str(version_cases)))

    # 24) referenced_reports_archived：先入库再引用（常规提示 / 严格失败）
    committed = root / "Auditor" / "reports" / "committed.md"
    committed.write_text("committed report\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=F", "-c", "user.email=f@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "report"], check=True, capture_output=True)
    (root / "Auditor" / "reports" / "uncommitted.md").write_text("not committed\n", encoding="utf-8")

    def archived_check_refs(tracked_only):
        record = {"module": "ref_mod",
                  "audits": [{"report": "Auditor/reports/committed.md"}]}
        if not tracked_only:
            record["audits"].append({"report": "Auditor/reports/uncommitted.md"})
        versions_path.write_text(json.dumps(record))
        gate.REPO = str(root)
        rep = gate.Report()
        gate.check_report_integrity(rep, strict=True)
        return not rep.failures
    # 构建输入（含子模块内与历史已移动路径）不是报告引用，不得据此判失败
    versions_path.write_text(json.dumps({"module": "ref_mod", "audits": [{"report": "Auditor/reports/committed.md"}],
                                         "builds": [{"sources": [{"path": "mod/upstream/zstd/CMakeLists.txt"},
                                                                 {"path": "mod/moved-away.json"}]}]}))
    gate.REPO = str(root)
    rep_src = gate.Report()
    gate.check_report_integrity(rep_src, strict=True)
    ref_cases = {"已入库引用通过": archived_check_refs(True),
                 "未入库引用在严格模式失败": not archived_check_refs(False),
                 "构建输入路径不误报": not rep_src.failures}
    gate.REPO = str(root)
    rep_warn = gate.Report()
    versions_path.write_text(json.dumps({"module": "ref_mod", "audits": [
        {"report": "Auditor/reports/committed.md"}, {"report": "Auditor/reports/uncommitted.md"}]}))
    gate.check_report_integrity(rep_warn, strict=False)
    ref_cases["常规模式仅提示"] = (not rep_warn.failures and bool(rep_warn.warnings))
    results.append(("referenced_reports_archived", all(ref_cases.values()), str(ref_cases)))

    # 24b) flattened_report_archive：压平交付把报告从工作树剔除后，引用仍成立（按提交字节归档）
    import hashlib as _hashlib
    flattened_rel = "Auditor/reports/flattened.md"
    flattened = root / flattened_rel
    flattened.write_text("flattened report bytes\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=F", "-c", "user.email=f@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "flattened report"],
                   check=True, capture_output=True)
    committed_sha = _hashlib.sha256(b"flattened report bytes\n").hexdigest()
    flattened.unlink()                      # 模拟交付压平：工作树里不再有该文件
    wrong_sha = "0" * 64

    def flattened_check(record_extra, strict=True):
        record = {"module": "flat_mod",
                  "audits": [dict({"report": flattened_rel}, **record_extra)]}
        versions_path.write_text(json.dumps(record))
        gate.REPO = str(root)
        rep = gate.Report()
        gate.check_report_integrity(rep, strict=strict)
        return rep
    ok_rep = flattened_check({"report_sha256": committed_sha})
    bad_rep = flattened_check({"report_sha256": wrong_sha})
    unknown_rep = flattened_check({})
    # 反例（AUD 复核 2026-11-15）：工作树里存在但脏改动／未入库时，不得用历史字节替它背书。
    flattened.write_text("flattened report bytes\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=F", "-c", "user.email=f@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "restore flattened report"],
                   check=True, capture_output=True)
    flattened.write_text("dirty local edit\n", encoding="utf-8")
    dirty_rep = flattened_check({"report_sha256": committed_sha})
    flattened.unlink()
    (root / flattened_rel).write_text("untracked new report\n", encoding="utf-8")
    untracked_rep = flattened_check({"report_sha256": committed_sha})
    # 压平态：文件仍在工作树、但不再被跟踪，字节与提交逐字节相同 → 视为归档
    (root / flattened_rel).write_text("flattened report bytes\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "rm", "--cached", "--quiet", flattened_rel],
                   check=True, capture_output=True)
    same_bytes_rep = flattened_check({"report_sha256": committed_sha})
    flat_cases = {
        "工作树缺失但提交字节相符→通过": not ok_rep.failures,
        "归档计数出现在说明里": any("以提交归档" in item[2] for item in ok_rep.checks),
        "登记哈希与提交字节不符→失败": bool(bad_rep.failures),
        "无登记哈希也按提交字节归档→通过": not unknown_rep.failures,
        "工作树脏改动不得被历史字节掩盖→失败": bool(dirty_rep.failures),
        "工作树未入库但字节与提交相同→通过（压平态）": not same_bytes_rep.failures,
        "工作树未入库且字节与提交不同→失败": bool(untracked_rep.failures),
    }
    results.append(("flattened_report_archive", all(flat_cases.values()), str(flat_cases)))

    # 25) report_version_commits：交接即提交（历史版本必须引用提交）
    def commits_check(with_pending=True, drop_history=False, mutate=None, strict=True):
        data = json.loads(json.dumps(good_record))
        versions = data["report_versions"][0]["versions"]
        versions[-1]["commit"] = None
        versions[-1].pop("pending_commit", None)
        if with_pending:
            versions[-1]["pending_commit"] = True
        if drop_history:
            versions[0]["commit"] = None
        if mutate:
            mutate(data)
        versions_path.write_text(json.dumps(data))
        gate.REPO = str(root)
        rep = gate.Report()
        gate.check_report_integrity(rep, strict=strict)
        return (not rep.failures) if strict else (not rep.failures and bool(rep.warnings))
    commit_cases = {
        "基线有提交+当前待提交通过": commits_check(strict=True),
        "历史版本缺提交被拒": not commits_check(drop_history=True, strict=True),
        "当前版未标待提交被拒": not commits_check(with_pending=False, strict=True),
        "常规模式仅提示": commits_check(with_pending=False, strict=False),
        "unarchived 缺说明被拒": not commits_check(
            mutate=lambda r: r["report_versions"][0].update(unarchived_versions=[{"sha256": "0" * 64}]), strict=True),
        # DEV-032：历史版本缺提交不得拿当前字节顶替——常规只提示、严格失败
        "历史缺提交常规仅提示": commits_check(drop_history=True, strict=False),
        # DEV-032 组合反例：缺提交但边界可推导时，后续段的追加哈希错误在常规模式也必须 FAIL
        "历史缺提交+追加哈希错误仍拒": not commits_check(
            drop_history=True, strict=False,
            mutate=lambda r: r["report_versions"][0]["versions"][-1].update(added_sha256="0" * 64)),
        # 边界不可推导（登记哈希与已知边界不符）时不猜追加内容，只报历史缺项
        "边界不可推导不误判": not commits_check(
            drop_history=True, strict=True,
            mutate=lambda r: r["report_versions"][0]["versions"][0].update(sha256="0" * 64)),
    }
    results.append(("report_version_commits", all(commit_cases.values()), str(commit_cases)))

    # 26) git_blob_at：子模块内容按父提交冻结的 gitlink 取字节（legacy/子模块支持回归）
    saved_repo = identity.REPO
    try:
        root = Path(make_tmp(prefix="selftest-submodule-"))
        env = ["-c", "user.name=F", "-c", "user.email=f@example.invalid", "-c", "commit.gpgsign=false"]
        sub = root / "upstream"
        (sub / "src").mkdir(parents=True)
        (sub / "src" / "file.txt").write_text("A\n", encoding="utf-8")
        for cmd in (["init", "-q"], ["add", "-A"], env + ["commit", "-qm", "A"]):
            subprocess.run(["git", "-C", str(sub)] + cmd, check=True, capture_output=True)
        parent = root / "parent"
        parent.mkdir()
        (parent / "outside.txt").write_text("x\n", encoding="utf-8")
        for cmd in (["init", "-q"], ["add", "-A"], env + ["commit", "-qm", "init"]):
            subprocess.run(["git", "-C", str(parent)] + cmd, check=True, capture_output=True)
        added = subprocess.run(["git", "-C", str(parent), "-c", "protocol.file.allow=always",
                                "submodule", "add", str(sub), "mod"],
                               capture_output=True, text=True)
        if added.returncode:
            results.append(("identity_submodule_blob", False,
                            f"无法构建子模块夹具: {added.stderr.strip()[:120]}"))
            return results
        subprocess.run(["git", "-C", str(parent)] + env + ["commit", "-qm", "add submodule"],
                       check=True, capture_output=True)
        frozen = subprocess.run(["git", "-C", str(parent), "rev-parse", "HEAD"],
                                capture_output=True, text=True).stdout.strip()
        # 前移子模块 HEAD：父提交冻结的字节必须仍然取自 gitlink
        (sub / "src" / "file.txt").write_text("B\n", encoding="utf-8")
        for cmd in (["add", "-A"], env + ["commit", "-qm", "B"]):
            subprocess.run(["git", "-C", str(sub)] + cmd, check=True, capture_output=True)
        identity.REPO = parent
        cases = {
            "冻结 gitlink 字节": identity.git_blob_at(frozen, "mod/src/file.txt") == b"A\n",
            "子模块工作区已前移仍取冻结值":
                identity.git_blob_at(frozen, "mod/src/file.txt") != (sub / "src" / "file.txt").read_bytes(),
            "缺失路径为 None": identity.git_blob_at(frozen, "mod/src/missing.txt") is None,
            "--filters 路径可用": identity.blobs_at(frozen, ["mod/src/file.txt"], filters=True).get("mod/src/file.txt") == b"A\n",
            "未知提交为 None": identity.git_blob_at("0" * 40, "mod/src/file.txt") is None,
        }
        # 子模块迁移：冻结提交引用旧路径，工作树已改名 → 通过冻结 .gitmodules 的稳定名读对象库
        moved = subprocess.run(["git", "-C", str(parent), "mv", "mod", "mod2"], capture_output=True, text=True)
        subprocess.run(["git", "-C", str(parent)] + env + ["commit", "-qm", "move submodule"],
                       check=True, capture_output=True)
        if moved.returncode == 0:
            cases["迁移后仍可读冻结旧路径"] = identity.git_blob_at(frozen, "mod/src/file.txt") == b"A\n"
            cases["迁移后新路径可读"] = identity.git_blob_at(frozen, "mod2/src/file.txt") is None
        # 逻辑名也迁移：模拟新 clone，只存在新名字的对象库，不靠旧 gitdir 幸存。
        if moved.returncode == 0:
            subprocess.run(["git", "-C", str(parent), "config", "-f", ".gitmodules", "--rename-section",
                            "submodule.mod", "submodule.mod2"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(parent), "config", "--rename-section", "submodule.mod", "submodule.mod2"],
                           check=True, capture_output=True)
            old_store = parent / ".git/modules/mod"
            new_store = parent / ".git/modules/mod2"
            old_store.rename(new_store)
            (parent / "mod2/.git").write_text("gitdir: " + os.path.relpath(new_store, parent / "mod2") + "\n")
            subprocess.run(["git", "-C", str(parent), "submodule", "sync"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(parent), "add", ".gitmodules"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(parent)] + env + ["commit", "-qm", "rename submodule identity"],
                           check=True, capture_output=True)
            identity._SUBMODULE_REPO_CACHE.clear()
            identity._BLOB_CACHE.clear()
            cases["逻辑名和路径均迁移仍读冻结对象"] = identity.git_blob_at(frozen, "mod/src/file.txt") == b"A\n"
            cases["改名后filters仍读冻结对象"] = identity.blobs_at(frozen, ["mod/src/file.txt"], filters=True).get("mod/src/file.txt") == b"A\n"
            cases["改名后缺失文件仍拒绝"] = identity.git_blob_at(frozen, "mod/src/missing.txt") is None
            # 无对应来源时不能借用其它模块的对象库。
            subprocess.run(["git", "-C", str(parent), "config", "-f", ".gitmodules", "submodule.mod2.url", "unrelated"],
                           check=True, capture_output=True)
            subprocess.run(["git", "-C", str(parent), "add", ".gitmodules"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(parent)] + env + ["commit", "-qm", "unrelated submodule source"],
                           check=True, capture_output=True)
            identity._SUBMODULE_REPO_CACHE.clear()
            identity._BLOB_CACHE.clear()
            cases["不同URL不能代替历史来源"] = identity.git_blob_at(frozen, "mod/src/file.txt") is None
        results.append(("identity_submodule_blob", all(cases.values()), str(cases)))
    finally:
        identity.REPO = saved_repo

    # 27) legacy_info：转接后同步 kp_compat 元信息（维护者侧回归）
    try:
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_sag", str(REPO / "tools" / "selftest_artifact_gate.py"))
        _sag = _ilu.module_from_spec(_spec); _spec.loader.exec_module(_sag)
        _pspec = _ilu.spec_from_file_location("_po", str(REPO / "patch_offsets.py"))
        _po = _ilu.module_from_spec(_pspec); _pspec.loader.exec_module(_po)
        modern, _ = _sag.fixture(kp_compat="modern")
        patched, ranges = _po.legacy_info(modern)
        offset = ranges[0]["offset"] if ranges else -1
        again, again_ranges = _po.legacy_info(patched)
        try:
            _po.legacy_info(_sag.fixture(kp_compat="weird")[0])
            rejected = False
        except ValueError:
            rejected = True
        cases = {
            "modern→legacy 同步": len(patched) == len(modern) and patched[offset:offset + 6] == b"legacy"
                                  and modern[offset:offset + 6] == b"modern",
            "范围记录": ranges == [{"offset": offset, "size": 6}],
            "已是 legacy 不改写": again == patched and again_ranges == [],
            "非法取值被拒": rejected,
        }
        results.append(("legacy_info_metadata", all(cases.values()), str(cases)))
    except Exception as exc:
        results.append(("legacy_info_metadata", False, f"夹具异常: {exc}"))

    # 28) structure：只查关键路径 + 目录级（模板/手册不再逐一点名）
    tmp = make_tmp()
    for rel, suffix, least in gate.REQUIRED_DIRS:
        os.makedirs(os.path.join(tmp, rel), exist_ok=True)
        for index in range(least if suffix else 0):
            open(os.path.join(tmp, rel, f"f{index}{suffix}"), "w").write("x")
    for rel in gate.REQUIRED_PATHS:
        target = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        open(target, "w").write("x")
    gate.REPO = tmp
    ok_rep = gate.Report()
    gate.check_structure(ok_rep)
    os.remove(os.path.join(tmp, "metadata", "identity.json"))
    bad_rep = gate.Report()
    gate.check_structure(bad_rep)
    results.append(("structure_core", not ok_rep.failures and bool(bad_rep.failures),
                    f"关键路径齐备通过={not ok_rep.failures}，缺 identity.json 被拒={bool(bad_rep.failures)}"))

    # 29) 问题单仪式：未关闭要 closure；已关闭要 resolution 或 closure
    has_meta = (REPO / "metadata" / "identity.json").is_file()
    def schema_ok(issue):
        if not has_meta:
            raise FileNotFoundError("远程副本不含 metadata/identity.json")
        _, main_sha, kp_sha = _schema_repo({"module": "mod", "status": "candidate", "version_declared": "1.0",
                                            "version_sources": {"makefile": "1.0"}, "builds": [], "issues": [issue]}, gate)
        rep = gate.Report()
        gate.check_metadata_schema(rep)
        return not rep.failures

    open_issue = {"id": "MNT-001", "severity": "中", "owner": "Developer", "status": "open",
                  "title": "t", "evidence": "e", "closure": "c"}
    closed_base = {"id": "MNT-001", "severity": "中", "owner": "Developer", "status": "closed",
                   "title": "t", "evidence": "e", "closed_by": "维护者"}
    if not has_meta:
        results.append(("issue_closure_ceremony", None, "跳过：远程副本不含 metadata/identity.json"))
    else:
        closure_cases = {
            "open 带 closure 通过": schema_ok(dict(open_issue)),
            "open 缺 closure 被拒": not schema_ok({k: v for k, v in open_issue.items() if k != "closure"}),
            "closed 只有 resolution 通过": schema_ok(dict(closed_base, resolution="r")),
            "closed 两者皆无被拒": not schema_ok(dict(closed_base)),
        }
        results.append(("issue_closure_ceremony", all(closure_cases.values()), str(closure_cases)))

    # 30) 实机复测必须绑定在册字节（事实判据，替代原先查报告 token）
    def device_ok(test):
        tmp, main_sha, kp_sha = _schema_repo(None, gate)
        art = {"name": "m_1.0.kpm", "sha256": "a" * 64}
        record = {"module": "mod", "status": "candidate", "version_declared": "1.0",
                  "version_sources": {"makefile": "1.0"}, "issues": [],
                  "builds": [{"build_id": "b", "instance_id": "m-1.0#1", "source_commit": main_sha,
                              "source_tree_sha256": "1" * 64, "fingerprint_sha256": "2" * 64, "toolchain": "t",
                              "kernelpatch_commit": kp_sha, "recipe": {}, "sources": [], "artifacts": [art]}],
                  "device_tests": [test]}
        json.dump(record, open(os.path.join(tmp, "metadata", "modules", "mod.json"), "w"))
        rep = gate.Report()
        gate.check_metadata_schema(rep)
        return not rep.failures

    good_test = {"kind": "retest-in-registry", "instance_id": "m-1.0#1",
                 "tested_bytes": {"sha256": "a" * 64, "registered": True, "in_registry_match": True}}
    def port_ok(derived_sha):
        tmp, main_sha, kp_sha = _schema_repo(None, gate)
        art = {"name": "m_1.0.kpm", "sha256": "a" * 64}
        record = {"module": "mod", "status": "candidate", "version_declared": "1.0",
                  "version_sources": {"makefile": "1.0"}, "issues": [],
                  "builds": [{"build_id": "b", "instance_id": "m-1.0#1", "source_commit": main_sha,
                              "source_tree_sha256": "1" * 64, "fingerprint_sha256": "2" * 64, "toolchain": "t",
                              "kernelpatch_commit": kp_sha, "recipe": {}, "sources": [], "artifacts": [art]}],
                  "binary_ports": [{"kind": "binary-port", "base_instance_id": "m-1.0#1",
                                    "derived": {"name": "m_1.0.kpm", "sha256": "c" * 64}}],
                  "device_tests": [{"kind": "retest-in-registry", "instance_id": "m-1.0#1",
                                    "tested_bytes": {"sha256": derived_sha, "registered": True,
                                                     "in_registry_match": True}}]}
        json.dump(record, open(os.path.join(tmp, "metadata", "modules", "mod.json"), "w"))
        rep = gate.Report()
        gate.check_metadata_schema(rep)
        return not rep.failures

    if not has_meta:
        results.append(("device_test_binding", None, "跳过：远程副本不含 metadata/identity.json"))
    else:
        device_cases = {
            "在册绑定通过": device_ok(dict(good_test)),
            "派生件绑定通过": port_ok("c" * 64),
            "非本实例派生件被拒": not port_ok("d" * 64),
            "未声明一致被拒": not device_ok(dict(good_test, tested_bytes={"sha256": "a" * 64})),
            "哈希不在产物中被拒": not device_ok(dict(good_test, tested_bytes=dict(good_test["tested_bytes"], sha256="b" * 64))),
            "非复测条目不检查": device_ok({"kind": "destructive-risk-verification", "instance_id": "m-1.0#1"}),
        }
        results.append(("device_test_binding", all(device_cases.values()), str(device_cases)))

    # 31) README 标题只作提示：版本事实由 Makefile ↔ version_declared 判定
    tmp = _gate_repo({"module": "rmod", "version_declared": "2.0",
                      "version_sources": {"makefile": "2.0", "readme_heading": "1.9"},
                      "builds": [{"instance_id": "b", "version": "2.0",
                                  "artifacts": [{"name": "a.kpm", "embedded": {"name": "rmod", "version": "2.0"}}]}]}, gate)
    os.makedirs(os.path.join(tmp, "rmod"), exist_ok=True)
    open(os.path.join(tmp, "rmod", "Makefile"), "w").write("MYKPM_VERSION := 2.0\n")
    rep = gate.Report()
    gate.check_version_consistency(rep)
    noted = any("README" in detail for _n, _s, detail in rep.checks)
    results.append(("readme_heading_note", not rep.failures and noted,
                    f"无失败={not rep.failures}，README 差异仅提示={noted}"))

    # 32) 卫生检查必须扫到中文为主的报告（探测边界切在多字节字符中间时曾整份跳过）
    tmp = make_tmp()
    subprocess.run(["git", "-C", tmp, "init", "-q"], check=True, capture_output=True)
    os.makedirs(os.path.join(tmp, "docs"), exist_ok=True)
    filler = "a" * (65536 - 2) + "中"           # 三字节汉字跨在 65536 边界上，必须能切到它的中间
    absolute = "/" + "Users" + "/someone/Library/Android/sdk/ndk/26.3"
    report = Path(tmp) / "docs" / "report.md"
    report.write_text(filler + "\nANDROID_NDK=" + absolute + "\n", encoding="utf-8")
    subprocess.run(["git", "-C", tmp, "add", "-A"], check=True, capture_output=True)
    gate.REPO = tmp
    rep = gate.Report()
    gate.check_hygiene(rep)
    caught = bool(rep.failures)
    report.write_text(filler + "\nANDROID_NDK=<NDK>\n", encoding="utf-8")
    rep2 = gate.Report()
    gate.check_hygiene(rep2)
    clean = not rep2.failures
    results.append(("hygiene_cjk_text", caught and clean,
                    f"中文报告里的绝对路径被检出={caught}，脱敏后通过={clean}"))

    # 文件发现机制支持项目ID的大小写展示；不修改产物/登记名的验收判据。
    cases = {
        "camel_base": identity.variant_of("NoMount_0.5.2.kpm", "nomount", "0.5.2") == "base",
        "camel_static": identity.variant_of("NoMount_0.5.2_baselines.kpm", "nomount", "0.5.2") == "baselines",
        "underscore_name": identity.variant_of("Zram_Zstd_1.0.0.kpm", "zram_zstd", "1.0.0") == "base",
        "wrong_project": identity.variant_of("Other_0.5.2.kpm", "nomount", "0.5.2") is None,
        "wrong_version": identity.variant_of("NoMount_0.5.3.kpm", "nomount", "0.5.2") is None,
        "wrong_extension": identity.variant_of("NoMount_0.5.2.ko", "nomount", "0.5.2") is None,
    }
    results.append(("artifact_prefix_case", all(cases.values()), str(cases)))
    # 新生成清单复用相同大块；身份内容不省略，旧清单与既有断言保留。
    shared_identity = load("identity_shared_inputs", REPO / "tools/identity.py")
    source_list = [{"path": f"mod/f{n}.c", "sha256": "a" * 64} for n in range(30)]
    plain = {"module": "mod", "builds": [
        {"instance_id": f"variant-{n}#1", "source_commit": "b" * 40,
         "sources": source_list, "recipe": {"captured": False, "returncode": 0, "command": "cmd" * 200}}
        for n in range(2)]}
    packed = shared_identity.compact_handoff(plain)
    decode = shared_identity.expand_handoff
    cases = {"legacy": decode(plain) == plain, "lossless": decode(packed) == plain,
             "smaller": len(json.dumps(packed)) < len(json.dumps(plain)),
             "input_not_mutated": "shared_data" not in plain,
             "strict_types_preserved": decode(packed)["builds"][0]["recipe"]["captured"] is False,
             "single_build_stays_legacy": shared_identity.compact_handoff({"builds": plain["builds"][:1]}) == {"builds": plain["builds"][:1]}}
    def shared_reject(name, mutate):
        bad = json.loads(json.dumps(packed))
        mutate(bad)
        try:
            decode(bad)
            cases[name] = False
        except (ValueError, TypeError):
            cases[name] = True
    shared_reject("missing_object", lambda x: x["shared_data"].pop(next(iter(x["shared_data"]))))
    shared_reject("wrong_object_hash", lambda x: x["shared_data"].__setitem__(next(iter(x["shared_data"])), []))
    shared_reject("unknown_schema", lambda x: x.__setitem__("handoff_schema", 3))
    shared_reject("boolean_schema", lambda x: x.__setitem__("handoff_schema", True))
    shared_reject("absent_schema", lambda x: x.pop("handoff_schema"))
    shared_reject("bad_pointer", lambda x: x["builds"][0].__setitem__("sources", {"data_ref": "0" * 64}))
    extra = ["unused" * 200]
    shared_reject("unused_object", lambda x: x["shared_data"].__setitem__(shared_identity.handoff_block_hash(extra)[0], extra))
    shared_reject("pointer_extra_fields", lambda x: x["builds"][0]["sources"].update(extra=True))
    # 同一 report_integrity 入口，悬空引用在 regular 和 strict 均失败。
    tmp = make_tmp("selftest-shared-handoff-")
    subprocess.run(["git", "-C", tmp, "init", "-q"], check=True, capture_output=True)
    (Path(tmp) / "metadata/modules").mkdir(parents=True)
    (Path(tmp) / "metadata/handoffs").mkdir(parents=True)
    sample = Path(tmp) / "metadata/handoffs/current.json"
    gate.REPO = tmp
    sample.write_text(json.dumps(packed))
    rep = gate.Report()
    gate.check_report_integrity(rep, True)
    cases["gate_valid"] = not rep.failures
    bad = json.loads(json.dumps(packed)); bad["shared_data"].pop(next(iter(bad["shared_data"])))
    sample.write_text(json.dumps(bad))
    for strict in (False, True):
        rep = gate.Report()
        gate.check_report_integrity(rep, strict)
        cases[f"gate_missing_{strict}"] = bool(rep.failures)
    results.append(("handoff_shared_inputs", all(cases.values()), str(cases)))
    # 维护者代办的报告生成机制：精确实例选择与另写协议解码器的宿主对照。
    generation = load("selftest_report_generation", REPO / "tools/selftest_report_generation.py")
    generation_cases = generation.run_checks()
    results.append(("report_generation_scope", all(generation_cases.values()), str(generation_cases)))
    # 25) deliverable_links：交付文档的相对链接必须落在交付集合内（子模块路径除外）。
    dl_root = Path(make_tmp())
    (dl_root / "docs").mkdir()
    (dl_root / "Developer" / "reports").mkdir(parents=True)
    (dl_root / ".gitignore").write_text("Developer/reports/*\n", encoding="utf-8")
    (dl_root / "Developer" / "reports" / "r.md").write_text("report\n", encoding="utf-8")
    (dl_root / "docs" / "target.md").write_text("target\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(dl_root), "init", "-q"], check=True, capture_output=True)
    pathlib.Path(dl_root / "docs" / "guide.md").write_text(
        "见 [目标](target.md) 与 [子模块](../KernelPatch/kernel/include/hook.h)\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(dl_root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(dl_root), "-c", "user.name=F", "-c", "user.email=f@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"], check=True, capture_output=True)

    def dl_check(text):
        (dl_root / "docs" / "guide.md").write_text(text, encoding="utf-8")
        subprocess.run(["git", "-C", str(dl_root), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(dl_root), "-c", "user.name=F", "-c", "user.email=f@example.invalid",
                        "-c", "commit.gpgsign=false", "commit", "-qm", "update", "--allow-empty"], check=True, capture_output=True)
        gate.REPO = str(dl_root)
        rep = gate.Report()
        gate.check_deliverable_links(rep)
        return rep

    dl_cases = {
        "ok_links_pass": not dl_check("见 [目标](target.md) 与 [子模块](../KernelPatch/kernel/include/hook.h)\n").failures,
        "report_link_fails": bool(dl_check("见 [报告](../Developer/reports/r.md)\n").failures),
        "missing_link_fails": bool(dl_check("见 [缺失](nope.md)\n").failures),
        "ignored_target_fails": bool(dl_check("见 [其自身](../Developer/reports/r.md) 与 [目标](target.md)\n").failures),
        "anchor_only_ok": not dl_check("见 [目标](target.md#小节)\n").failures,
    }
    results.append(("deliverable_links_scope", all(dl_cases.values()), str(dl_cases)))
    # 26) companion_zip_binary：配套 ZIP 内层可执行必须与登记一致且能在 Android 上加载（DEV-117）。
    import hashlib as _hashlib2
    import struct as _struct
    import zipfile as _zipfile

    def sym_elf(tls_align, bionic=False):
        ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
        phdr = _struct.pack("<IIQQQQQQ", 7, 0, 0, 0, 0, 0, 0, tls_align)   # PT_TLS
        head = ident + _struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        blob = head + phdr + (b"bionic" if bionic else b"musl")
        return blob

    cb_root = Path(make_tmp())
    (cb_root / "metadata" / "modules").mkdir(parents=True)
    (cb_root / "art").mkdir()

    def cb_case(tls_align, bionic, registered):
        zbuf = cb_root / "art" / "pkg.zip"
        payload = sym_elf(tls_align, bionic)
        with _zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("bin/nm", payload)
            zf.writestr("module.prop", "version=v9.9\n")
        digest = _hashlib2.sha256(payload).hexdigest()
        record = {"module": "cbmod", "packages": [{
            "kind": "companion-zip", "instance_id": "cb#1", "version": "9.9",
            "path": "art/pkg.zip", "zip_entries": 2, "status": "device-tested",
            "inner_bin": {"name": "bin/nm", "sha256": registered(digest)}}]}
        (cb_root / "metadata" / "modules" / "cbmod.json").write_text(json.dumps(record))
        gate.REPO = str(cb_root)
        rep = gate.Report()
        gate.check_companion_zip_binary(rep)
        return not rep.failures

    cb_cases = {
        "musl_align4_通过": cb_case(4, False, lambda d: d),
        "bionic_align64_通过": cb_case(64, True, lambda d: d),
        "bionic_align8_被拒": not cb_case(8, True, lambda d: d),
        "哈希截断_被拒": not cb_case(4, False, lambda d: d[:16]),
        "哈希不符_被拒": not cb_case(4, False, lambda d: "0" * 64),
    }
    gate.REPO = str(REPO)
    results.append(("companion_zip_binary_scope", all(cb_cases.values()), str(cb_cases)))
    # 27) 静态基线边车收集：`*.kpm.json` 必须与 `.kpm` 一起被 collect_artifacts 收进同一实例。
    ident_spec = importlib.util.spec_from_file_location("dsh_identity_sidecar", REPO / "tools" / "identity.py")
    ident = importlib.util.module_from_spec(ident_spec)
    ident_spec.loader.exec_module(ident)
    sc_root = Path(make_tmp())
    (sc_root / "NoMount_9.9.9.kpm").write_bytes(b"kpm")
    (sc_root / "NoMount_9.9.9_baselines.kpm").write_bytes(b"kpm-b")
    (sc_root / "NoMount_9.9.9_baselines.kpm.json").write_bytes(b"{}")
    got = ident.collect_artifacts("nomount", sc_root, "9.9.9", None)
    by_variant = {variant: (path.name, [e.name for e in extras]) for variant, path, extras in got}
    sc_cases = {
        "动态件无边车": by_variant.get("base") == ("NoMount_9.9.9.kpm", []),
        "基线件带边车": by_variant.get("baselines") == ("NoMount_9.9.9_baselines.kpm",
                                                     ["NoMount_9.9.9_baselines.kpm.json"]),
        "件数正确": len(got) == 2,
    }
    results.append(("identity_sidecar_collection", all(sc_cases.values()), str(sc_cases)))
    # 提交标识解析：缩写与全量都必须被接受。
    # 2026-11-17 实际缺陷：`git cat-file --batch-check` 输出的第一列是**规范化全量 SHA**，
    # 旧实现拿它当白名单 ⇒ 记录里写 7 位缩写一律被判「不可解析」。历史记录恰好都写全量，
    # 缺陷因此长期潜伏；补这条回归，防止换实现时再次退化。
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                          capture_output=True).stdout.decode().strip()
    commit_cases = {}
    if len(head) == 40:
        gate.REPO = str(REPO)
        commit_cases = {
            "full_ok": gate.resolve_commit(head),
            "abbrev_ok": gate.resolve_commit(head[:7]),
            "short_both_ok": gate.resolve_commits([head[:7], head]) == {head[:7], head},
            "garbage_rejected": not gate.resolve_commit("0" * 7),
        }
    results.append(("commit_id_forms", (all(commit_cases.values()) if commit_cases else None),
                    str(commit_cases) if commit_cases else "非 git 工作树，跳过"))

    # 公共构建输入只对显式引用生效：无须改变既有候选命令或历史输入集合。
    root = Path(make_tmp("selftest-shared-kpm-"))
    mod = root / "example"
    mod.mkdir()
    for name in ("kpm_utils.h", "kpm_toolchain.mk", "kpm_runtime.c"):
        (root / name).touch()
    makefile = mod / "Makefile"
    saved_root = identity.REPO
    try:
        identity.REPO = root
        known = {"example/Makefile", "kpm_utils.h"}
        cases = {
            "历史入口": ("MYKPM_VERSION := 1.0\n", set()),
            "仅选择工具链": ("include ../kpm_toolchain.mk\n# 可选 ../kpm_runtime.c\n", {"kpm_toolchain.mk"}),
            "工具链与运行时": ("include ../kpm_toolchain.mk\nobjs := example.c ../kpm_runtime.c\n",
                               {"kpm_toolchain.mk", "kpm_runtime.c"}),
        }
        shared_cases = {}
        for label, (recipe, dependencies) in cases.items():
            makefile.write_text(recipe)
            shared_cases[label] = set(identity.source_files("example", mod)) == known | dependencies
        (root / "kpm_runtime.c").unlink()
        shared_cases["缺失的依赖不能消失"] = "kpm_runtime.c" in identity.source_files("example", mod)
    finally:
        identity.REPO = saved_root
    results.append(("shared_kpm_build_inputs", all(shared_cases.values()), str(shared_cases)))

    # KP 填充槽绑定：`kf_mem*` 为 DEF 必须失败（AUD-055 那类「装不上但身份核验通过」）。
    kf_cases = _kfunc_binding_cases(gate)
    results.append(("kfunc_binding", all(kf_cases.values()), str(kf_cases)))

    # 元数据冷热归档封签与跨表核验（R14）。
    arch_cases = _metadata_archive_seal_cases(gate, identity)
    results.append(("metadata_archive_seal", all(arch_cases.values()), str(arch_cases)))
    return results


def _metadata_archive_seal_cases(gate, ident):
    import hashlib
    root = Path(make_tmp("selftest-meta-archive-"))
    (root / "metadata" / "modules").mkdir(parents=True)
    (root / "metadata" / "archive" / "modules").mkdir(parents=True)
    (root / "Developer" / "reports" / "handoffs").mkdir(parents=True)
    (root / "artifacts" / "amod-1.0+g111111111111.r22222222.kp3333333.gcc#1").mkdir(parents=True)
    (root / "metadata" / "identity.json").write_text(json.dumps({
        "process": "tri-role", "process_version": "1", "gate": {}, "ownership": {}, "paths": {},
        "conventions": {
            "severities": ["高"], "issue_statuses": ["open", "closed"],
            "issue_owners": ["Developer"], "issue_prefixes": ["DEV"],
            "issue_frequencies": ["未知"], "issue_confidences": ["已确认"],
            "issue_classes": ["product", "record"],
        },
    }))
    # 建一个最小 git 提交以供 verify_build 复算
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@t"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "t"], check=True)
    (root / "amod").mkdir()
    src_file = root / "amod" / "a.c"
    src_file.write_text("int x;\n")
    subprocess.run(["git", "-C", str(root), "add", "amod/a.c"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "--no-gpg-sign", "-q", "-m", "init"], check=True)
    commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                            capture_output=True, text=True, check=True).stdout.strip()
    src_sha = hashlib.sha256(src_file.read_bytes()).hexdigest()
    tree_sha = ident.source_tree_sha256_from_files([("amod/a.c", src_sha)])
    kp_commit = "3" * 40
    build_id, fp = ident.build_id_of("amod", "1.0", "base", tree_sha, "gcc", kp_commit, "4" * 64)
    iid = f"{build_id}#1"
    art_dir = root / "artifacts" / iid
    art_dir.mkdir(parents=True, exist_ok=True)
    art_file = art_dir / "amod_1.0.kpm"
    art_file.write_bytes(b"fake-kpm")
    art_sha = hashlib.sha256(b"fake-kpm").hexdigest()
    cold_build = {
        "module": "amod", "version": "1.0", "variant": "base", "kind": "candidate",
        "build_id": build_id, "instance_id": iid, "source_commit": commit,
        "source_dirty": False, "source_tree_sha256": tree_sha,
        "sources": [{"path": "amod/a.c", "sha256": src_sha}],
        "toolchain": "gcc", "kernelpatch_commit": kp_commit,
        "fingerprint_sha256": fp,
        "recipe": {"captured": True, "returncode": 0, "dry_run_sha256": "4" * 64, "compiler_sha256": "5" * 64},
        "build_transaction": {
            "source_commit": commit, "source_tree_sha256": tree_sha,
            "kernelpatch_commit": kp_commit, "recipe_sha256": "4" * 64,
            "input_unchanged": True, "returncode": 0,
        },
        "artifacts": [{"name": "amod_1.0.kpm", "path": f"artifacts/{iid}/amod_1.0.kpm", "sha256": art_sha}],
    }
    cold_issue = {
        "id": "DEV-900", "severity": "高", "owner": "Developer", "status": "closed",
        "closed_by": "Auditor", "resolution": "done", "title": "old", "evidence": "e",
    }
    cold_path = root / "metadata" / "archive" / "modules" / "amod.json"
    cold_bytes = (json.dumps({"module": "amod", "archive_schema": 1, "builds": [cold_build],
                              "issues": [cold_issue], "binary_ports": []}, indent=2) + "\n").encode()
    cold_path.write_bytes(cold_bytes)
    cold_sha = hashlib.sha256(cold_bytes).hexdigest()
    hot_path = root / "metadata" / "modules" / "amod.json"
    hot_record = {
        "module": "amod", "status": "candidate", "version_declared": "1.0",
        "version_sources": {}, "builds": [], "issues": [],
        "archive": {"path": "metadata/archive/modules/amod.json", "sha256": cold_sha,
                    "builds": 1, "issues": 1, "binary_ports": 0},
    }
    hot_path.write_text(json.dumps(hot_record, indent=2) + "\n")
    handoff_file = root / "Developer" / "reports" / "handoffs" / "h.json"
    handoff_file.write_text(json.dumps({
        "module": "amod", "handoff_by": "Developer", "handoff_at": "2026-12-29T00:00:00Z",
        "builds": [cold_build],
    }))

    saved_gate_repo, saved_ident_repo = gate.REPO, ident.REPO
    out = {}
    try:
        gate.REPO, ident.REPO = str(root), root
        # 正例：封签匹配通过 metadata_schema + handoff_registration 认冷表
        rep = gate.Report()
        gate.check_metadata_schema(rep)
        out["valid_seal_schema"] = not rep.failures
        rep = gate.Report()
        gate.check_handoff_registration(rep)
        out["handoff_sees_cold"] = not rep.failures
        # 正例：冷表 verify --instance-id 回落命中
        class _Args:
            module = "amod"
            instance_id = iid
            profile = "candidate"
            worktree = False
            check_build_args = False
            include_archived = False
            json = True
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_verify = ident.cmd_verify(_Args())
        out["verify_cold_fallback"] = (rc_verify == 0)
        # 正例：import-manifest 对冷表同配方幂等跳过
        class _Imp:
            path = str(handoff_file)
            by = "维护者"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_dup = ident.cmd_import_manifest(_Imp())
        out["import_cold_idempotent"] = (rc_dup == 0 and "跳过重复 1" in buf.getvalue())
        # 反例：同 build_id 不同哈希必须拒绝
        bad_build = json.loads(json.dumps(cold_build))
        bad_build["instance_id"] = f"{build_id}#2"
        bad_build["artifacts"][0]["sha256"] = "9" * 64
        bad_h = root / "Developer" / "reports" / "handoffs" / "h_bad.json"
        bad_h.write_text(json.dumps({
            "module": "amod", "handoff_by": "Developer", "handoff_at": "2026-12-29T00:00:00Z",
            "builds": [bad_build],
        }))
        _Imp.path = str(bad_h)
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            rc_bad = ident.cmd_import_manifest(_Imp())
        out["import_cold_conflict_rejected"] = (rc_bad == 3)
        # 反例：冷热表 issue 编号重复必须失败
        dup_hot = json.loads(json.dumps(hot_record))
        dup_hot["issues"] = [{
            "id": "DEV-900", "severity": "高", "owner": "Developer", "status": "open",
            "closure": "c", "title": "dup", "evidence": "e",
        }]
        hot_path.write_text(json.dumps(dup_hot))
        rep = gate.Report()
        gate.check_metadata_schema(rep)
        out["dup_issue_rejected"] = any("编号重复" in f for f in rep.failures)
        # 反例：篡改冷表字节必须失败
        hot_path.write_text(json.dumps(hot_record))
        cold_path.write_bytes(cold_bytes + b" ")
        rep = gate.Report()
        gate.check_metadata_schema(rep)
        out["tampered_seal_rejected"] = any("封签不匹配" in f for f in rep.failures)
    finally:
        gate.REPO, ident.REPO = saved_gate_repo, saved_ident_repo
    return out


def run_checks():
    try:
        return _run_checks()
    finally:
        for path in TEMP_DIRS:
            shutil.rmtree(path, ignore_errors=True)
        TEMP_DIRS.clear()


def main():
    results = run_checks()
    if "--json" in sys.argv:
        print(json.dumps([{"name": n, "ok": ok, "detail": d} for n, ok, d in results],
                         ensure_ascii=False, indent=2))
    else:
        for name, ok, detail in results:
            mark = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
            print(f"[{mark}] {name:22s} {detail}")
        failed = [n for n, ok, _ in results if ok is False]
        skipped = [n for n, ok, _ in results if ok is None]
        total = len(results) - len(skipped)
        tail = f"，{len(skipped)} 项跳过（依赖本地元数据，不计为通过）" if skipped else ""
        print(f"\n工具自检：{total - len(failed)}/{total} 通过{tail}")
    return 0 if all(ok is not False for _, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
