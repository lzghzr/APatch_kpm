#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""元数据冷热归档：将历史构建、已关闭问题与退役派生件移入冷表，并以 SHA-256 封签绑定活表。

用法:
  python3 tools/archive_metadata.py                 # 归档全部活跃模块（幂等）
  python3 tools/archive_metadata.py --dry-run       # 仅预览前后体积与条目数
  python3 tools/archive_metadata.py --module nomount
"""

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MODULES_DIR = REPO / "metadata" / "modules"
ARCHIVE_DIR = REPO / "metadata" / "archive" / "modules"
ARCHIVE_SCHEMA = 1
ARCHIVE_KEYS = (
    "builds",
    "audits",
    "device_tests",
    "acceptances",
    "deliveries",
    "issues",
    "binary_ports",
    "packages",
    "maintainer_records",
)


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_version(text):
    return re.sub(r"_(n|d|nd|network|debug|network_debug)$", "", (text or "").strip())


def canonical_key(item):
    return json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def dump_json_bytes(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _entry_dedupe_key(section, item):
    if section == "builds" and isinstance(item, dict) and item.get("instance_id"):
        return ("instance_id", item["instance_id"])
    if section == "issues" and isinstance(item, dict) and item.get("id"):
        return ("id", item["id"])
    return ("json", canonical_key(item))


def _merge_section(section, existing, incoming):
    merged = list(existing)
    seen = {_entry_dedupe_key(section, item) for item in merged}
    added = 0
    for item in incoming:
        key = _entry_dedupe_key(section, item)
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)
        added += 1
    return merged, added


def _compute_hot_iids(record):
    decl = normalize_version(record.get("version_declared", ""))
    builds = record.get("builds", []) or []
    hot_iids = set()

    if builds:
        latest_commit = builds[-1].get("source_commit")
        for b in builds:
            if latest_commit and b.get("source_commit") == latest_commit and b.get("instance_id"):
                hot_iids.add(b["instance_id"])
        latest_ver = normalize_version(builds[-1].get("version", ""))
        if decl and latest_ver != decl:
            for b in builds:
                if normalize_version(b.get("version", "")) == decl and b.get("instance_id"):
                    hot_iids.add(b["instance_id"])

    deliveries = record.get("deliveries", []) or []
    if deliveries and deliveries[-1].get("instance_id"):
        hot_iids.add(deliveries[-1]["instance_id"])

    singular = record.get("acceptance")
    if isinstance(singular, dict) and singular.get("instance_id"):
        hot_iids.add(singular["instance_id"])

    acceptances = record.get("acceptances", []) or []
    if acceptances and acceptances[-1].get("instance_id"):
        hot_iids.add(acceptances[-1]["instance_id"])

    for issue in record.get("issues", []) or []:
        if issue.get("status") in ("closed", "wontfix"):
            continue
        for field in ("instance_id", "fixed_instance_id", "verified_instance_id"):
            val = issue.get(field)
            if isinstance(val, str) and val:
                hot_iids.add(val)

    return hot_iids


def _package_is_hot(pkg, hot_pkg_versions):
    return normalize_version(pkg.get("version", "")) in hot_pkg_versions


def _compute_hot_pkg_versions(record):
    pkgs = record.get("packages", []) or []
    versions = set()
    decl = normalize_version(record.get("version_declared", ""))
    if decl:
        versions.add(decl)
    if pkgs:
        latest_ver = normalize_version(pkgs[-1].get("version", ""))
        if latest_ver:
            versions.add(latest_ver)
    # 保留最近一条已验收/已实测配套包版本
    for pkg in reversed(pkgs):
        status = str(pkg.get("status", "")).lower()
        if status in ("accepted", "device-tested") or pkg.get("accepted_at"):
            ver = normalize_version(pkg.get("version", ""))
            if ver:
                versions.add(ver)
                break
    return versions


def _mr_references_hot(item, hot_iids):
    if not hot_iids:
        return False
    blob = canonical_key(item)
    return any(iid in blob for iid in hot_iids)


def split_record(record):
    hot_iids = _compute_hot_iids(record)
    decl = normalize_version(record.get("version_declared", ""))
    hot_pkg_versions = _compute_hot_pkg_versions(record)

    hot = dict(record)
    cold = {}

    def partition(section, keep_fn):
        if section not in record:
            return
        items = record.get(section) or []
        kept, moved = [], []
        for idx, item in enumerate(items):
            if keep_fn(idx, item, items):
                kept.append(item)
            else:
                moved.append(item)
        hot[section] = kept
        cold[section] = moved

    partition("builds", lambda _i, b, _all: b.get("instance_id") in hot_iids)
    partition("audits", lambda _i, a, _all: (
        a.get("instance_id") in hot_iids
        or (not a.get("instance_id") and bool(decl) and decl in canonical_key(a))
    ))
    partition("device_tests", lambda _i, t, _all: t.get("instance_id") in hot_iids)
    partition("acceptances", lambda _i, a, _all: a.get("instance_id") in hot_iids)
    partition("deliveries", lambda _i, d, _all: d.get("instance_id") in hot_iids)
    partition("issues", lambda _i, iss, _all: iss.get("status") not in ("closed", "wontfix"))
    partition("binary_ports", lambda _i, bp, _all: bp.get("base_instance_id") in hot_iids)
    partition("packages", lambda _i, p, _all: _package_is_hot(p, hot_pkg_versions))
    partition("maintainer_records", lambda i, mr, all_items: (
        i >= len(all_items) - 5 or _mr_references_hot(mr, hot_iids)
    ))

    return hot, cold


def archive_module(module_path, dry_run=False):
    raw_hot_old = module_path.read_bytes()
    record = json.loads(raw_hot_old.decode("utf-8"))
    module = record.get("module") or module_path.stem

    if record.get("status") == "archived":
        return {"module": module, "status": "skip-archived", "before": len(raw_hot_old), "after": len(raw_hot_old)}

    archive_file = ARCHIVE_DIR / f"{module}.json"
    rel_archive = str(archive_file.relative_to(REPO)) if str(archive_file).startswith(str(REPO)) else str(archive_file)
    if archive_file.is_file():
        old_archive_bytes = archive_file.read_bytes()
        archive_data = json.loads(old_archive_bytes.decode("utf-8"))
    else:
        old_archive_bytes = None
        archive_data = {"module": module, "archive_schema": ARCHIVE_SCHEMA}

    hot, cold_incoming = split_record(record)
    total_added = 0
    for section in ARCHIVE_KEYS:
        existing = archive_data.get(section)
        incoming = cold_incoming.get(section, [])
        if existing is None and not incoming:
            if section in record:
                archive_data[section] = []
            continue
        merged, added = _merge_section(section, existing or [], incoming)
        archive_data[section] = merged
        total_added += added

    has_cold_data = any(archive_data.get(k) for k in ARCHIVE_KEYS)
    if not has_cold_data and not archive_file.is_file():
        return {"module": module, "status": "noop", "before": len(raw_hot_old), "after": len(raw_hot_old),
                "added": 0, "builds": (len(record.get("builds", [])), len(hot.get("builds", []))),
                "issues": (len(record.get("issues", [])), len(hot.get("issues", [])))}

    if total_added > 0 or old_archive_bytes is None:
        archive_data["updated_at"] = utcnow()
        new_archive_bytes = dump_json_bytes(archive_data)
    else:
        new_archive_bytes = old_archive_bytes

    new_archive_sha = sha256_bytes(new_archive_bytes)
    existing_seal = record.get("archive") or {}
    seal_matches = (
        existing_seal.get("path") == rel_archive
        and existing_seal.get("sha256") == new_archive_sha
        and existing_seal.get("builds") == len(archive_data.get("builds", []))
        and existing_seal.get("issues") == len(archive_data.get("issues", []))
        and existing_seal.get("binary_ports") == len(archive_data.get("binary_ports", []))
    )

    if total_added == 0 and seal_matches and old_archive_bytes is not None:
        return {"module": module, "status": "unchanged", "before": len(raw_hot_old), "after": len(raw_hot_old),
                "added": 0, "builds": (len(record.get("builds", [])), len(hot.get("builds", []))),
                "issues": (len(record.get("issues", [])), len(hot.get("issues", [])))}

    hot["archive"] = {
        "path": rel_archive,
        "sha256": new_archive_sha,
        "builds": len(archive_data.get("builds", [])),
        "issues": len(archive_data.get("issues", [])),
        "binary_ports": len(archive_data.get("binary_ports", [])),
        "updated_at": archive_data.get("updated_at") or utcnow(),
    }
    new_hot_bytes = dump_json_bytes(hot)

    if not dry_run:
        if total_added > 0 or old_archive_bytes is None:
            atomic_write(archive_file, new_archive_bytes)
        atomic_write(module_path, new_hot_bytes)

    return {
        "module": module,
        "status": "would-archive" if dry_run else "archived",
        "before": len(raw_hot_old),
        "after": len(new_hot_bytes),
        "archive_size": len(new_archive_bytes),
        "added": total_added,
        "builds": (len(record.get("builds", [])), len(hot.get("builds", []))),
        "issues": (len(record.get("issues", [])), len(hot.get("issues", []))),
        "binary_ports": (len(record.get("binary_ports", [])), len(hot.get("binary_ports", []))),
        "packages": (len(record.get("packages", [])), len(hot.get("packages", []))),
    }


def main():
    ap = argparse.ArgumentParser(description="元数据冷热归档（幂等、SHA-256 封签绑定）")
    ap.add_argument("--module", help="仅处理指定模块")
    ap.add_argument("--dry-run", action="store_true", help="仅预览，不写入文件")
    args = ap.parse_args()

    if not MODULES_DIR.is_dir():
        print(f"error: 找不到 {MODULES_DIR}", file=sys.stderr)
        return 1

    if args.module:
        targets = [MODULES_DIR / f"{args.module}.json"]
        if not targets[0].is_file():
            print(f"error: 找不到 {targets[0]}", file=sys.stderr)
            return 1
    else:
        targets = sorted(p for p in MODULES_DIR.iterdir() if p.suffix == ".json")

    total_before, total_after, total_added = 0, 0, 0
    for path in targets:
        res = archive_module(path, dry_run=args.dry_run)
        total_before += res["before"]
        total_after += res["after"]
        total_added += res.get("added", 0)
        if res["status"] == "skip-archived":
            print(f"{res['module']:22s} skip (status=archived, {res['before']/1024:.1f} KB)")
        elif res["status"] in ("noop", "unchanged"):
            print(f"{res['module']:22s} {res['status']} ({res['before']/1024:.1f} KB, added=0)")
        else:
            print(
                f"{res['module']:22s} {res['status']}: {res['before']/1024:7.1f} KB -> {res['after']/1024:6.1f} KB "
                f"(cold={res['archive_size']/1024:7.1f} KB, +{res['added']} moved, "
                f"builds {res['builds'][0]}->{res['builds'][1]}, "
                f"issues {res['issues'][0]}->{res['issues'][1]}, "
                f"bp {res['binary_ports'][0]}->{res['binary_ports'][1]}, "
                f"pkg {res['packages'][0]}->{res['packages'][1]})"
            )
    print(f"\n总计：活表 {total_before/1024/1024:.2f} MB -> {total_after/1024/1024:.2f} MB（本次迁入冷表 {total_added} 条）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
