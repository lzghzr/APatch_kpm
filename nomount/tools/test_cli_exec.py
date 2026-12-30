#!/usr/bin/env python3
"""执行生产安装脚本，区分 CLI 加载、KPM 连接失败并验证失败时不创建数据或快捷入口。"""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = r'''#!/bin/sh
printf '%s\n' "${*:-probe}" >> "$CALLS"
case "$*" in
    '')
        case "$MODE" in
            exit134) echo "executable's TLS segment is underaligned: alignment is 8, needs to be at least 64 for ARM64 Bionic" >&2; exit 134 ;;
            exit126) echo 'cannot execute binary file' >&2; exit 126 ;;
            exit127) echo 'not found' >&2; exit 127 ;;
            badhelp) echo 'unexpected application'; exit 1 ;;
            zero) echo 'NoMount CLI (nm) - Usage Guide:'; exit 0 ;;
        esac
        printf 'NoMount CLI (nm) - Usage Guide:\n\nRule Commands:\n'; exit 1 ;;
    version)
        [ "$MODE" != queryerror ] || exit 7
        if [ "$MODE" = wrongversion ]; then echo '25 (KPM fixture)'; else echo "$VERSION (KPM fixture)"; fi ;;
    'uid block_isolated')
        [ "$MODE" != isolatederror ] || exit 7
        if [ "$MODE" = badisolated ]; then echo unknown; else echo 0; fi ;;
    *) echo "unexpected operation: $*" >&2; exit 99 ;;
esac
'''
HARNESS = r'''
ui_print() { printf '%s\n' "$*"; }
abort() { ui_print "$*"; exit 1; }
set_perm() { printf 'set_perm\n' >> "$WRITES"; }
mkdir() { printf 'mkdir\n' >> "$WRITES"; }
ln() { printf 'ln\n' >> "$WRITES"; }
. "$1"
'''


class CliExecutionTests(unittest.TestCase):
    def run_install(self, mode='ready', version='24'):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'bin').mkdir()
            binary = root / 'bin/nm'
            binary.write_text(CLI)
            binary.chmod(0o755)
            shutil.copyfile(ROOT / 'module/common.sh', root / 'common.sh')
            calls, writes = root / 'calls', root / 'writes'
            env = dict(os.environ, APATCH='true', ARCH='arm64', MODPATH=str(root),
                       CALLS=str(calls), WRITES=str(writes), MODE=mode, VERSION=version)
            result = subprocess.run(['sh', '-c', HARNESS, 'fixture',
                                     str(ROOT / 'module/customize.sh')],
                                    env=env, text=True, capture_output=True)
            return (result, calls.read_text().splitlines(), writes.read_text().splitlines())

    def test_supported_protocols_install_after_execution_probe(self):
        for version in ('22', '23', '24'):
            with self.subTest(version=version):
                result, calls, writes = self.run_install(version=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ['probe', 'version', 'uid block_isolated'])
                self.assertEqual(writes, ['set_perm', 'mkdir', 'ln'])
                self.assertIn('NoMount 已连接', result.stdout)

    def test_cli_load_failures_stop_before_kpm_and_install_writes(self):
        for mode in ('exit134', 'exit126', 'exit127', 'badhelp', 'zero'):
            with self.subTest(mode=mode):
                result, calls, writes = self.run_install(mode)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(calls, ['probe'])
                self.assertEqual(writes, ['set_perm'])
                self.assertIn('配套 CLI 无法在本机执行', result.stdout)
                self.assertNotIn('无法连接 NoMount', result.stdout)
                if mode == 'exit134':
                    self.assertIn('TLS segment is underaligned', result.stdout)
                    self.assertIn('退出码 134', result.stdout)

    def test_driver_errors_remain_connection_failures(self):
        for mode, calls in [('queryerror', ['probe', 'version']),
                            ('wrongversion', ['probe', 'version']),
                            ('isolatederror', ['probe', 'version', 'uid block_isolated']),
                            ('badisolated', ['probe', 'version', 'uid block_isolated'])]:
            with self.subTest(mode=mode):
                result, actual, writes = self.run_install(mode)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(actual, calls)
                self.assertEqual(writes, ['set_perm'])
                self.assertIn('无法连接 NoMount', result.stdout)
                self.assertNotIn('配套 CLI 无法在本机执行', result.stdout)


class CliAliasUnloadTests(unittest.TestCase):
    """宿主编译适配后的 nm.h（ASan+UBSan），核对 TST-006 别名卸载去重与 DEV-106 契约。"""

    def test_alias_unload_deduplication_and_dev106_contract(self):
        import sys
        sys.path.insert(0, str(ROOT / 'tools'))
        from build_zip import adapt_cli_header
        orig_h = (ROOT / 'upstream/nomount/userspace/src/nm.h').read_text()
        adapted_h = adapt_cli_header(orig_h)
        # 在宿主机用桩函数替换 nm_send_payload，验证真实 nm_del_* / nm_apply_module / nm_apply_all 路径。
        marker = 'static noinline int nm_send_payload(struct nm_payload *payload, size_t total_size) {'
        end_marker = 'static int nm_enable_multipage(struct nm_payload *payload) {'
        s = adapted_h.index(marker)
        e = adapted_h.index(end_marker)
        adapted_h = (
            adapted_h[:s]
            + 'static int nm_send_payload(struct nm_payload *payload, size_t total_size);\n\n'
            + adapted_h[e:]
        )
        harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <sys/xattr.h>
static ssize_t mock_fgetxattr(int fd, const char *name, void *value, size_t size) {
    (void)fd; (void)name; (void)value; (void)size;
    errno = ENODATA;
    return -1;
}
#define fgetxattr mock_fgetxattr
#include "nm_adapted.h"

struct mock_rule {
    char vpath[PATH_MAX];
    char rpath[PATH_MAX];
    unsigned int flags;
    unsigned int uid, uid_end, deny_start, deny_end;
    int active;
};

static struct mock_rule g_rules[64];
static int g_nrules;
static int g_add_calls;
static int g_del_calls;
static int g_list_calls;
static char g_add_paths[64][PATH_MAX];
static char g_add_reals[64][PATH_MAX];
static char g_del_paths[64][PATH_MAX];
static const char *g_fail_del_path;
static int g_fail_del_errno;

static void mock_reset(void) {
    memset(g_rules, 0, sizeof(g_rules));
    g_nrules = 0;
    g_add_calls = 0;
    g_del_calls = 0;
    g_list_calls = 0;
    g_fail_del_path = NULL;
    g_fail_del_errno = 0;
}

static void mock_add_rule_scoped(const char *vpath, const char *rpath, unsigned int flags,
                                 unsigned int uid, unsigned int uid_end,
                                 unsigned int deny_start, unsigned int deny_end) {
    struct mock_rule *r = &g_rules[g_nrules++];
    memset(r, 0, sizeof(*r));
    strncpy(r->vpath, vpath, sizeof(r->vpath) - 1);
    if (rpath) strncpy(r->rpath, rpath, sizeof(r->rpath) - 1);
    r->flags = flags;
    r->uid = uid; r->uid_end = uid_end;
    r->deny_start = deny_start; r->deny_end = deny_end;
    r->active = 1;
}

static void mock_add_rule(const char *vpath, const char *rpath, unsigned int flags) {
    mock_add_rule_scoped(vpath, rpath, flags, 0, 0, 0, 0);
}

static int nm_send_payload(struct nm_payload *payload, size_t total_size) {
    (void)total_size;
    if (payload->cmd == NM_CMD_GET_VERSION) {
        const char *ver = "24 (KPM fixture)";
        payload->data_size = (unsigned int)strlen(ver);
        memcpy(payload->buffer, ver, payload->data_size);
        payload->status = 0;
        return 0;
    }
    if (payload->cmd == NM_CMD_GET_LIST) {
        g_list_calls++;
        unsigned int pos = 0;
        for (int i = 0; i < g_nrules; i++) {
            if (!g_rules[i].active) continue;
            struct nm_rule_hdr h;
            memset(&h, 0, sizeof(h));
            h.flags = g_rules[i].flags;
            h.uid = g_rules[i].uid;
            h.uid_end = g_rules[i].uid_end;
            h.deny_start = g_rules[i].deny_start;
            h.deny_end = g_rules[i].deny_end;
            h.v_len = (unsigned short)strlen(g_rules[i].vpath);
            h.r_len = (unsigned short)strlen(g_rules[i].rpath);
            memcpy(payload->buffer + pos, &h, sizeof(h));
            pos += sizeof(h);
            memcpy(payload->buffer + pos, g_rules[i].vpath, h.v_len);
            pos += h.v_len;
            memcpy(payload->buffer + pos, g_rules[i].rpath, h.r_len);
            pos += h.r_len;
        }
        payload->data_size = pos;
        payload->arg1 = ~0U;
        payload->status = 0;
        return 0;
    }
    if (payload->cmd == NM_CMD_ADD_RULE) {
        unsigned int pos = 0;
        int rc = 0;
        while (pos < payload->data_size) {
            struct nm_rule_hdr h;
            memcpy(&h, payload->buffer + pos, sizeof(h));
            pos += sizeof(h);
            char vp[PATH_MAX], rp[PATH_MAX];
            memcpy(vp, payload->buffer + pos, h.v_len);
            vp[h.v_len] = '\0';
            pos += h.v_len;
            memcpy(rp, payload->buffer + pos, h.r_len);
            rp[h.r_len] = '\0';
            pos += h.r_len;
            strncpy(g_add_paths[g_add_calls], vp, PATH_MAX - 1);
            g_add_paths[g_add_calls][PATH_MAX - 1] = '\0';
            strncpy(g_add_reals[g_add_calls], rp, PATH_MAX - 1);
            g_add_reals[g_add_calls][PATH_MAX - 1] = '\0';
            g_add_calls++;

            /* 模拟 KPM 严格契约：
             * 1. 同 vpath 同范围替换，同范围不同排除集合返回 -EEXIST；
             * 2. 不同 vpath 但同 (anchor_dev, anchor_ino, suffix) 命中同 boundary 子项返回 -EEXIST。 */
            int handled = 0;
            dev_t d1 = 0; ino_t i1 = 0; const char *s1 = NULL; size_t sl1 = 0;
            int has1 = !nm_del_resolve_target(vp, &d1, &i1, &s1, &sl1);
            for (int i = 0; i < g_nrules; i++) {
                if (!g_rules[i].active) continue;
                if (!strcmp(g_rules[i].vpath, vp)) {
                    if (g_rules[i].uid == h.uid && g_rules[i].uid_end == h.uid_end) {
                        if (g_rules[i].deny_start != h.deny_start || g_rules[i].deny_end != h.deny_end) {
                            if (!rc) rc = -EEXIST;
                        } else {
                            strncpy(g_rules[i].rpath, rp, sizeof(g_rules[i].rpath) - 1);
                            g_rules[i].flags = h.flags;
                        }
                        handled = 1;
                        break;
                    }
                } else if (has1) {
                    dev_t d2 = 0; ino_t i2 = 0; const char *s2 = NULL; size_t sl2 = 0;
                    if (!nm_del_resolve_target(g_rules[i].vpath, &d2, &i2, &s2, &sl2) &&
                        d1 == d2 && i1 == i2 && sl1 == sl2 && !memcmp(s1, s2, sl1)) {
                        if (!rc) rc = -EEXIST;
                        handled = 1;
                        break;
                    }
                }
            }
            if (!handled) mock_add_rule_scoped(vp, rp, h.flags, h.uid, h.uid_end, h.deny_start, h.deny_end);
        }
        payload->status = rc;
        return rc;
    }
    if (payload->cmd == NM_CMD_DEL_RULE) {
        unsigned int pos = 0;
        int rc = 0;
        while (pos < payload->data_size) {
            struct nm_del_hdr h;
            memcpy(&h, payload->buffer + pos, sizeof(h));
            pos += sizeof(h);
            char vp[PATH_MAX];
            memcpy(vp, payload->buffer + pos, h.v_len);
            vp[h.v_len] = '\0';
            pos += h.v_len;
            strncpy(g_del_paths[g_del_calls], vp, PATH_MAX - 1);
            g_del_paths[g_del_calls][PATH_MAX - 1] = '\0';
            g_del_calls++;
            if (g_fail_del_path && !strcmp(vp, g_fail_del_path)) {
                if (!rc) rc = g_fail_del_errno;
                continue;
            }
            int found = 0;
            for (int i = 0; i < g_nrules; i++) {
                if (g_rules[i].active && !strcmp(g_rules[i].vpath, vp)) {
                    g_rules[i].active = 0;
                    found = 1;
                    break;
                }
            }
            if (!found && !rc) rc = -ENOENT;
        }
        payload->status = rc;
        return rc;
    }
    return -EINVAL;
}

static void mkfile(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0);
    close(fd);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *base = argv[1];
    char p1[PATH_MAX], p2[PATH_MAX], p3[PATH_MAX], p4[PATH_MAX];
    char alias_a[PATH_MAX], alias_b[PATH_MAX], target_dir[PATH_MAX];
    char v_a[PATH_MAX], v_b[PATH_MAX], v_sub_a[PATH_MAX], v_sub_b[PATH_MAX];

    /* 宿主机上构造指向同一底层目录的两个别名目录（模拟 APEX 双别名） */
    snprintf(target_dir, sizeof(target_dir), "%s/real_cacerts", base);
    assert(mkdir(target_dir, 0755) == 0);
    snprintf(alias_a, sizeof(alias_a), "%s/alias_a", base);
    snprintf(alias_b, sizeof(alias_b), "%s/alias_b", base);
    assert(symlink(target_dir, alias_a) == 0);
    assert(symlink(target_dir, alias_b) == 0);

    /* 1. 同模块包含两个指向同一底层目录的别名路径，内核仅保留先加载的 alias_a */
    snprintf(v_a, sizeof(v_a), "%s/cert.0", alias_a);
    snprintf(v_b, sizeof(v_b), "%s/cert.0", alias_b);
    snprintf(v_sub_a, sizeof(v_sub_a), "%s/newsub/extra.0", alias_a);
    snprintf(v_sub_b, sizeof(v_sub_b), "%s/newsub/extra.0", alias_b);

    struct nm_workspace *ws = NULL;
    assert(posix_memalign((void **)&ws, _Alignof(struct nm_workspace), sizeof(*ws)) == 0);
    assert(ws);
    memset(ws, 0, sizeof(*ws));
    ws->payload_size = sizeof(ws->payload);
    struct nm_args args;
    memset(&args, 0, sizeof(args));
    struct nm_del_state st;

    /* 场景 A：正向顺序（先 alias_a 后 alias_b），含不存在的虚拟子目录 newsub */
    mock_reset();
    mock_add_rule(v_a, "/mod/a/cert.0", 0);
    mock_add_rule(v_sub_a, "/mod/a/extra.0", 0);
    mock_add_rule(alias_a, "", NM_FLAG_VIRTUAL_DIR); /* 自动父目录应被忽略 */
    nm_del_state_init(&st);
    ws->payload.cmd = NM_CMD_DEL_RULE;
    struct nm_walk ctx = { .payload = &ws->payload, .args = &args, .del_state = &st,
                           .path = "/mod/a", .root_len = sizeof("/mod/a") - 1 };
    assert(nm_del_record(&ctx, v_a, 0) == 0);
    assert(nm_del_record(&ctx, v_b, 0) == 0);
    assert(nm_del_record(&ctx, v_sub_a, 0) == 0);
    assert(nm_del_record(&ctx, v_sub_b, 0) == 0);
    assert(nm_del_flush_groups(&ctx) == 0);
    assert(g_list_calls == 1);
    assert(g_del_calls == 2);
    assert(!strcmp(g_del_paths[0], v_a));
    assert(!strcmp(g_del_paths[1], v_sub_a));
    nm_del_state_free(&st);

    /* 场景 B：反向顺序（先遍历 alias_b 再 alias_a，但内核活动规则是 alias_a） */
    mock_reset();
    mock_add_rule(v_a, "/mod/a/cert.0", 0);
    nm_del_state_init(&st);
    ctx.del_state = &st;
    assert(nm_del_record(&ctx, v_b, 0) == 0);
    assert(nm_del_record(&ctx, v_a, 0) == 0);
    assert(nm_del_flush_groups(&ctx) == 0);
    assert(g_del_calls == 1);
    assert(!strcmp(g_del_paths[0], v_a));
    nm_del_state_free(&st);

    /* 场景 C：DEV-106 契约——已卸载后重复卸载，仍发一次 DEL 并返回 -ENOENT */
    mock_reset();
    nm_del_state_init(&st);
    ctx.del_state = &st;
    assert(nm_del_record(&ctx, v_a, 0) == 0);
    assert(nm_del_record(&ctx, v_b, 0) == 0);
    assert(nm_del_flush_groups(&ctx) == -ENOENT);
    assert(g_del_calls == 1);
    assert(!strcmp(g_del_paths[0], v_a));
    nm_del_state_free(&st);

    /* 场景 D：真实删除错误（如 -EIO）必须继续上报 */
    mock_reset();
    mock_add_rule(v_a, "/mod/a/cert.0", 0);
    g_fail_del_path = v_a;
    g_fail_del_errno = -EIO;
    nm_del_state_init(&st);
    ctx.del_state = &st;
    assert(nm_del_record(&ctx, v_a, 0) == 0);
    assert(nm_del_record(&ctx, v_b, 0) == 0);
    assert(nm_del_flush_groups(&ctx) == -EIO);
    assert(g_del_calls == 1);
    nm_del_state_free(&st);

    /* 场景 E：跨模块 --all 共享 nm_del_state，模块 A 卸载后模块 B 不再重复发 DEL */
    mock_reset();
    mock_add_rule(v_a, "/mod/a/cert.0", 0);
    nm_del_state_init(&st);
    ctx.del_state = &st;
    /* 模块 /mod/a 仅含 alias_b；活动记录复用了另一模块的 alias_a 拼写 */
    assert(nm_del_record(&ctx, v_b, 0) == 0);
    assert(nm_del_flush_groups(&ctx) == 0);
    assert(g_del_calls == 1);
    /* 模块 /mod/b 含 alias_a，共享同一 del_state 不重复删除 */
    strcpy(ctx.path, "/mod/b");
    assert(nm_del_record(&ctx, v_a, 0) == 0);
    assert(nm_del_flush_groups(&ctx) == 0);
    assert(g_del_calls == 1);
    assert(st.unclaimed == 0);
    nm_del_state_free(&st);

    /* 场景 F：真实文件树经 cmd_module_load_or_unload(--all) 验证模块扫描与卸载 */
    snprintf(p1, sizeof(p1), "%s/mods", base);
    assert(mkdir(p1, 0755) == 0);
    snprintf(p2, sizeof(p2), "%s/mods/m1", base);
    assert(mkdir(p2, 0755) == 0);
    /* 使用 tmp 目录内自定义分区名验证 --targets + MODULE_DIR */
    snprintf(p3, sizeof(p3), "%s/mods/m1/tmp", base);
    assert(mkdir(p3, 0755) == 0);
    snprintf(p4, sizeof(p4), "%s/mods/m1/tmp/nm_tst006_probe.txt", base);
    mkfile(p4);
    mock_reset();
    mock_add_rule("/tmp/nm_tst006_probe.txt", p4, 0);
    setenv("MODULE_DIR", p1, 1);
    char *argv_all[] = { "nm", "module", "unload", "--all", "--targets=tmp" };
    parse_arguments(5, argv_all, &args);
    assert(cmd_module_load_or_unload(ws, &args, 0) == 0);
    assert(g_del_calls == 1);
    assert(!strcmp(g_del_paths[0], "/tmp/nm_tst006_probe.txt"));
    /* 再次卸载同一模块：DEV-106 返回非 0 */
    assert(cmd_module_load_or_unload(ws, &args, 0) == 1);

    /* 场景 G（TST-007）：同模块含双别名目录（含缺失虚拟子目录），load 侧按目标锚点去重，不触发 -EEXIST */
    mock_reset();
    struct nm_add_state ast;
    nm_add_state_init(&ast);
    memset(&args, 0, sizeof(args));
    ws->payload.cmd = NM_CMD_ADD_RULE;
    ws->payload.arg1 = ws->payload.data_size = 0;
    struct nm_walk lctx = { .payload = &ws->payload, .args = &args, .add_state = &ast };
    ast.module_gen = 1;
    strncpy(lctx.path, "/mod/a/cert.0", sizeof(lctx.path) - 1);
    assert(nm_queue_module_rule(&lctx, 0, v_a) == 0);
    strncpy(lctx.path, "/mod/a/cert_alias.0", sizeof(lctx.path) - 1);
    assert(nm_queue_module_rule(&lctx, 0, v_b) == 0);
    strncpy(lctx.path, "/mod/a/extra.0", sizeof(lctx.path) - 1);
    assert(nm_queue_module_rule(&lctx, 0, v_sub_a) == 0);
    strncpy(lctx.path, "/mod/a/extra_alias.0", sizeof(lctx.path) - 1);
    assert(nm_queue_module_rule(&lctx, 0, v_sub_b) == 0);
    assert(nm_flush_rules(&ws->payload) == 0);
    assert(g_add_calls == 2);
    assert(!strcmp(g_add_paths[0], v_a) && !strcmp(g_add_paths[1], v_sub_a));

    /* 场景 H（TST-007 跨模块 --all）：后加载模块通过另一别名覆盖同一底层目标，复用首条 vpath 干净替换 */
    ast.module_gen = 2;
    strncpy(lctx.path, "/mod/b/override.0", sizeof(lctx.path) - 1);
    assert(nm_queue_module_rule(&lctx, 0, v_b) == 0);
    assert(nm_flush_rules(&ws->payload) == 0);
    assert(g_add_calls == 3);
    assert(!strcmp(g_add_paths[2], v_a) && !strcmp(g_add_reals[2], "/mod/b/override.0"));
    nm_add_state_free(&ast);

    /* 场景 I（TST-007 严格 -EEXIST 冲突契约保留）：KPM 已有不同排除集合规则时，load 必须仍报 -EEXIST */
    mock_reset();
    mock_add_rule_scoped(v_a, "/existing/cert.0", 0, 0, 0, 100, 200);
    nm_add_state_init(&ast);
    memset(&args, 0, sizeof(args));
    args.deny_start = 300;
    args.deny_end = 400;
    ws->payload.cmd = NM_CMD_ADD_RULE;
    ws->payload.arg1 = ws->payload.data_size = 0;
    lctx.args = &args;
    lctx.add_state = &ast;
    ast.module_gen = 1;
    strncpy(lctx.path, "/mod/a/cert.0", sizeof(lctx.path) - 1);
    assert(nm_queue_module_rule(&lctx, 0, v_a) == 0);
    assert(nm_flush_rules(&ws->payload) == -EEXIST);
    nm_add_state_free(&ast);

    free(ws);
    puts("PASS: TST-006/TST-007 alias load/unload deduplication and DEV-106/EEXIST contracts");
    return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='nomount-alias-test-') as directory:
            dp = Path(directory)
            (dp / 'nm_adapted.h').write_text(adapted_h)
            (dp / 'harness.c').write_text(harness)
            binary = dp / 'harness'
            subprocess.run(
                ['clang', '-Wall', '-Werror', '-Wno-unused-function', '-Wno-macro-redefined',
                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-g',
                 str(dp / 'harness.c'), '-o', str(binary)],
                check=True,
            )
            work = dp / 'work'
            work.mkdir()
            res = subprocess.run([str(binary), str(work.resolve())], text=True, capture_output=True,
                                 env=dict(os.environ, UBSAN_OPTIONS='halt_on_error=1'))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn('PASS: TST-006', res.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
