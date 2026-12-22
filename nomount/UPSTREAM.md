# 上游基线与差异

- 仓库：<https://github.com/maxsteeel/nomount>
- 配套 ZIP 冻结上游：`v2.4.0`，完整提交 `950d2ca6193d26fcd460e39397c31758e04d06ae`。
- KPM 移植的上游源码对照点：`950d2ca6193d26fcd460e39397c31758e04d06ae`（沿用本地模块化架构与生命周期模型，选择性同步协议与功能变更）。
- 上游内核版本标记：`NOMOUNT_BASE_VERSION = 24`；KPM 使用协议 24，配套 ZIP 兼容 22/23/24，保留 4 KiB 单页回退与旧驱动兼容。
- 内核实现：[`kernel/src/nomount.c`](https://github.com/maxsteeel/nomount/blob/950d2ca6193d26fcd460e39397c31758e04d06ae/kernel/src/nomount.c) 与 [`kernel/src/nomount.h`](https://github.com/maxsteeel/nomount/blob/950d2ca6193d26fcd460e39397c31758e04d06ae/kernel/src/nomount.h)。
- 用户态工具和元模块使用同一冻结提交，控制协议与 KPM 一起核对。KPM业务实现单独维护，管理索引保留独立规则及进程上下文退役；inode持有独立path和目录节点。小对象优先原生slab分配，目录缓存按绑定及属性核对。

上游 README 声明 `kernel/` 为 GPL-2，其余部分为 GPL-3；根目录保留上游 LICENSE。移植文件保留来源与适用许可证。

KPM 的内核实现整体沿用 GPL-2.0-only；线协议取自 GPL-2 的 `kernel/src/nomount.h`。公共辅助代码中 GPL-2.0-or-later 的部分在本 KPM 中按 GPL-2 使用。许可证全文见 [上游内核许可证](upstream/nomount/kernel/LICENSE)。

配套 ZIP 的用户态工具、脚本与 WebUI 沿用 GPL-3.0-only，包内附完整许可证、适配后的用户态源码、补丁及编译脚本。KPM 与 ZIP 分开构建，通过 keyring 系统调用通信；GPL-3 用户态实现不链接进 KPM。

原作者：maxsteeel。KPM 移植与配套改造：Codex（OpenAI，AI 开发贡献）。上游其他贡献者的署名保留；配套修改范围和日期见 [来源说明](module/NOTICE.md)。

Git 子模块位于 `nomount/upstream/nomount`，由父仓库 gitlink 冻结上述提交。

## 当前差异清单

实现状态核对日期：2026-12-22（PST，维护者同步验收与三内核实测状态）。差异按待处理、已处理、有意保留分类；已处理项另注明候选、复核和验收状态，独立结论引用对应角色的记录。

下文的角色报告路径标识本地证据，不随 `main` 发布；复核时从本地 `dev` 分支或维护者提供的归档取得。实现范围、验证阶段与已知边界直接列在本清单中。

### 比较基线

- **2026-12-21：[上游正式版 v2.4.0](https://github.com/maxsteeel/nomount/releases/tag/v2.4.0)** 指向 `950d2ca6193d26fcd460e39397c31758e04d06ae`；相对本地上次评估点 `39ca8983e494986a5b68586073f6803d923434ed` 新增 21 个提交，相对 `v2.3.1` 累计 90 个提交。核心变化为控制协议升至 v24（支持最高 1 MiB 多页批量传输与自动回退）、`nm rule list --mod`、WebUI 驱动检测与外部注入模块管理、M3E 界面及多语言更新。上游 `master` 在 `v2.4.0` 之后另有 5 个提交（`cd1cc93`～`dd2a564`，属 LKM 读路径重构与目录锁调整），本轮未迁入。

- **2026-12-13：[上游 dev 较上次增加 29 个提交](https://github.com/maxsteeel/nomount/compare/30389557eafcbda50bfbe1a671e2f46810d163b9...39ca8983e494986a5b68586073f6803d923434ed)**，从 `3038955` 到 `39ca898`，涉及 5 个文件（+532／−234）。相对 v2.3.1 共 69 个提交；master 仍为 `6849f00`。本地从 `dev` 的 `d08ee5d100d6bad5256ee0c355973e9bea6c6660` 选择性回移 CLI 和启动改动，随后适配 KPM 规则来源软链接与 ZIP 的 LKM 识别。冻结 gitlink 与协议不变。

- **2026-12-09：v2.3.1 之后的增量**。正式版与本地冻结 gitlink 同为 `dcd77d0`；[上游 master](https://github.com/maxsteeel/nomount/commit/6849f00a342b80338fb4398765f75f014dbcd557) 多 1 个提交，[上游 dev](https://github.com/maxsteeel/nomount/compare/dcd77d03e9912f397a586d7da81694d1628f170e...30389557eafcbda50bfbe1a671e2f46810d163b9) 多 40 个提交（含 master 的 1 个），涉及 8 个文件。命令编号、载荷布局和线协议 23 保持不变。直接套用 dev 用户态输入时，原本地补丁会在模块扫描段冲突，本轮在冻结版上选择性回移。

- **2026-11-19：v2.3.1 评估**。本地对照为 `dev` 的 `9786fc731f711d3dd96900ecdcd84396926589db`；起点评估的 ZIP 为 `v2.3.0-20261116`、KPM 为 `2.3.0-20261114`。[上游 v2.3.1](https://github.com/maxsteeel/nomount/releases/tag/v2.3.1) 指向 `dcd77d03e9912f397a586d7da81694d1628f170e`，[相对上一版冻结提交的差分](https://github.com/maxsteeel/nomount/compare/00e7c5d4fdbf1e58decea3522b8eb7207a46d413...dcd77d03e9912f397a586d7da81694d1628f170e) 为 48 个提交、15 个文件（+882／−510）。发布页以较早的 v2.3.0-720 为对照；统一扫描、白化归属、路径引用及主题取色已有落地，不重复计入本轮收益。

- 2026-11-16 配套 CLI/WebUI 的冻结上游：`00e7c5d4fdbf1e58decea3522b8eb7207a46d413`；相对 `611f2420abfd49c716e7e1ca685a7b6143eb2cae` 新增 9 个用户态／脚本提交，内核与协议无差分。配套 ZIP 更新为 `v2.3.0-20261116`；KPM 保持 `2.3.0-20261114`。逐提交评估（本地 `Developer/reports/2026-11-16-nomount-dev-assessment.md`）与实现记录（本地 `Developer/reports/2026-11-16-nomount-dev-implementation.md`）。
- 性能结果采用源码：`c69e4cbeb8ccd86dd44b9a196edc86d3692e2677`；保留异步退役，物化与查找恢复基线。单项候选身份与自检（本地 `Developer/reports/responses/2026-11-15-nomount-async-selected.md`），差分审计与点测采纳（本地 `Developer/reports/2026-11-15-nomount-async-confirmation.md`）。
- DEV-108／DEV-109 联合候选源码：`f9965b9e20be04f8831cde7a5738de0bf62f06b9`；包含 DEV-107 修复。KPM 与 ZIP 版本标记保持，实例身份见联合回执（本地 `Developer/reports/responses/2026-11-15-nomount-dev108-109.md`）。
- KPM 虚拟 backing／枚举续读源码：`834c7b813681abcfc67601b5bfce8fe128705ec6`；DEV-107 空虚拟目录回收候选源码：`89003bee2149e4d4562ee527f2979d21bbb69ed5`。
- 模块 CLI 初版源码：`ed32e6425767ba2a6068efce4eca58d0924800f9`；DEV-106 修复源码：`03ada11138df5bf84f7ad691e622b586f50490f6`；配套 ZIP 版本 `2.3.0-20261115`，KPM 版本仍为 `2.3.0-20261114`。
- 迁移前查询记录：master 为 `7914458ca71dfa3a8c162fa97fdb69332db7a690`，相对旧冻结提交 `ab93ee32a589ccb021257b3c1f280e058520d844` 仅修正上游 `update.json` 下载 URL；dev 为上述 `611f2420…`。以上为迁移前查询快照。

### v2.4.0 对照

| 范围 | 相对上次评估点（`39ca898`）新增的差异 | 可行性与必要性 |
| --- | --- | --- |
| KPM／ZIP：协议 v24 多页载荷 | `db8473f`／`d84235a`／`e24b4cb` 新增 16 字节 `nm_key_payload` 描述符与最高 1 MiB 批量收发，旧驱动自动回退 4 KiB 单页。 | **已适配 KPM 与配套 ZIP**。KPM 侧按 `<= 4096 B` 分片回写兼容 KernelPatch 全部 `compat_copy_to_user` 后端（含 `trace_seq_to_user`），非输出命令仅回写 28 B 头部；缺 `vmemdup_user` 的老内核返回 `-EOPNOTSUPP` 触发 CLI 自动回退。 |
| KPM：启动随机哈希盐 | `get_random_bytes` 初始化路径哈希盐（`void (*)(void*, size_t)` 匹配 5.18+ 原型），缺失或返回 0 时回退魔数。 | **已适配 KPM**。 |
| ZIP：CLI 列表与规则过滤 | `a0d30b1` 新增 `nm rule list --mod=<id\|path>`；本轮同时补齐 `ACTION_RULE_LIST`／`ACTION_UID_LIST`／`cmd_module_list` 缓冲区边界校验，并修复 `TST-006`／`TST-007` 同目标目录别名卸载与加载去重。 | **已适配配套 ZIP**，保留 `mods`（含 `root`/`links`）+ `rules` 流式 JSON、DEV-106 重复卸载 `ENOENT` 契约、严格 `EEXIST` 冲突与 DEV-108 标记优先级。 |
| ZIP：WebUI v2.4.0 | `a0d44bf` 驱动不可用时隐藏模块与排除页签、`b57c942` 外部注入模块显示与热管理、`d18aecb` `ksu.pm`、M3E 样式与 Crowdin 多语言更新。 | **已适配配套 ZIP**，`detectDriver()` 改接 `nm_check_api`（v22/v23/v24），保留首页驱动类型徽标、`nm_dump_rules` 与本地计数逻辑。 |
| CLI：断链二次重试 | `112955d` 加载遇断链时整模块重扫一轮，依赖吞掉 `EEXIST`。 | **有意不采用**。本地 KPM 已通过 `211804e` 直接将末端软链接（含断链）发布为 `DT_LNK` 规则，且保留严格 `EEXIST` 冲突检测。 |
| 启动防死循环与 LKM 专项 | `065159f` 启动计数防循环脚本，及 `e338f1b`/`a1fd68b`/`048ce6a`/`82a7f80` 与 `v2.4.0` 后 5 个 LKM 读路径提交。 | **仅记录，不移植**。APatch 自带三次 bootloop 安全模式；LKM sysfs 隐藏、模块卸载与直接读路径重构不适用于 KPM。 |

### v2.3.1 对照

| 范围 | 相对冻结提交新增的差异 | 可行性与必要性 |
| --- | --- | --- |
| ZIP：CLI 列表与 WebUI | `nm module list --json` 从返回模块、链接与规则明细，改为仅返回带 `fileCount`／`hasInjectable` 的 `mods`；归属计数移入 CLI。WebUI 同步调整列表、首页状态缓存、应用列表和渲染。 | **已适配配套 ZIP**，保留列表格式与 WebUI 归属计数；上游性能数据不作为本地收益。 |
| ZIP：解析与扫描 | UID／参数校验、路径归一化与保留 backing 末尾斜杠语义；列表为空时减少扫描。加载时新增白化子树剪枝，撤销仍下钻；xattr 查询失败一律视为没有 opaque 标记。 | **采用输入校验**；保留本地目录标记顺序（非空 `.replace`／opaque 优先于 `.remove`）、load／unload 对称和 DEL 去重。区分缺少 xattr 与权限／I/O 错误，保留成功规则和失败汇总。 |
| KPM：VFS 生命周期 | 上游 LKM 改在 `put_super` 恢复操作表，处理恢复期间的回调，延迟释放代理 xattr 表；虚拟对象拒绝文件句柄编码，原生对象继续走原回调。 | **仅记录，不移植。** NoMount KPM 禁止运行时卸载，驻留到重启；KernelPatch 未提供可依赖的卸载拦截。上游 LKM 的卸载与回调恢复流程不纳入本轮。 |
| KPM：路径及属性正确性 | 规则路径、flag／UID 校验，目录项按实际类型输出，open／write 后刷新代理 inode 尺寸，失效 backing 子项重验证；另有虚拟对象的 rename／hardlink 防护、异步直接 I/O 拒绝及 mmap 标志更新。 | **仅作差异记录。** 本地已有虚拟对象修改防护、异步 I/O 拒绝与 mmap 按位更新；保留固定 backing 身份、旧 FD 和本地错误码。 |
| KPM：协议与性能 | 控制协议仍为 23，线格式未改；上游规则分页改用桶内游标，扩大叶节点哈希和 UID Bloom，并复用路径哈希、自动父规则及目录叶节点。 | **不需同步升级 KPM**。CLI 从 0 开始并原样回传内核回复的游标；保留本地分页与显式规则可见性，ZIP 回归覆盖 22／23。性能改动无本地负载证据，暂缓。 |
| 启动、构建与发布 | 上游改启动文件锁、孤儿锁及 UID 失败日志，更新 LKM 启动脚本及构建流程、Kconfig、构建选项、版本与更新源。 | **不随 ZIP 迁入**。继续用现有 KPM 启动和回执方式；本地 ZIP 发布 CI 已按 DEV-117 改用 Zig/musl。 |

**迁移前复现**：用旧版 `build_zip.py` 分别处理冻结提交和 v2.3.1 的原始输入。冻结输入的三项生成转换均通过；v2.3.1 的 `cli-module.patch` 有 8／11 个补丁块失败。`nm.c` 与 WebUI 的文本替换仍能执行，但生成版 `readModules()` 还读取 `data.rules`。用两版各自的空列表格式运行该函数：冻结版正常，v2.3.1 抛出 `TypeError: data.rules is not iterable`。这两项为形成候选前的宿主差分证据。

### 已处理

**维护者验收状态（2026-12-22）**：`2.4.0-20261221` 动态／静态 KPM（`a83ea29`，KernelPatch `0.14.0` / `48c21d79`）与配套 ZIP（`0570e2c`，`nomount-zip-2.4.0-20261221+g7a0c7ca4feb4.zig0.17.1#1`）已完成独立审计与增量审计（`AUD-068`／`AUD-069` 已闭单，本地 `Auditor/reports/2026-12-21-nomount-v240-dev-audit.md`、`2026-12-21-nomount-v240-dev-aud068-069-closure.md`、`2026-12-21-nomount-v240-dev-tst007-incremental-audit.md`）及三内核真机实测通过（4.4 `10/10`、5.15 动态版与 `TST-007` 聚焦复测 `8/8`、6.12 Android 17 `8/8`，本地 `Tester/reports/2026-12-21-nomount-v240-dev-XQ-DQ72-live.md`、`2026-12-21-nomount-tst007-retest.md`、`2026-12-22-nomount-v240-dev-4.4-live.md`、`2026-12-22-nomount-v240-dev-6.12-live.md`），`TST-007` 已关闭；维护者已登记验收并同步 `nomount/release-check.json`。开发自检明细见本地 `Developer/reports/responses/2026-12-21-nomount-v240-dev.md`。

- **控制协议 v24 多页传输与分片回写（KPM `2.4.0-20261221` + ZIP `v2.4.0-20261221`）**：KPM 接入 16 字节 `nm_key_payload` 描述符与 `vmemdup_user`/`kvfree` 路径（最高 1 MiB），通过 `nm_copy_to_user_all()` 按 `<= 4096 B` 分片回写兼容 `trace_seq_to_user` 等全部 KernelPatch 后端，非输出命令仅回写 28 B 头部；缺少 `vmemdup_user` 的内核返回 `-EOPNOTSUPP` 由 CLI 回退 4 KiB 单页。权限不足继续返回 `EPERM`。
- **路径哈希随机盐（KPM `2.4.0-20261221`）**：`nm_rules.c` 启动时通过 `get_random_bytes`（`size_t` 原型）生成 `nm_hash_salt`，不可用时回退魔数。
- **v2.4.0 用户态 CLI 与 WebUI 同步（ZIP `v2.4.0-20261221`）**：冻结 gitlink 升至 `v2.4.0`（`950d2ca6`）；接入 `nm rule list --mod`、列表解码边界校验、WebUI 驱动检测（`nm_check_api` v22/v23/v24）与外部注入模块管理；保留 `dev` 既有 `MODULE_DIR`、批量 `--all`、驱动类型徽标、`nm_dump_rules`、DEV-108 标记顺序与严格 `EEXIST`。
- **`TST-006` / `TST-007` 同目标别名加载与卸载去重（ZIP `v2.4.0-20261221`）**：`nm module load`（及 `--all`）通过 `nm_add_state` 按最深已存在父目录 `(st_dev, st_ino)` + 相对后缀去重不同虚拟路径别名（同模块跳过重复别名、跨模块复用首条虚拟路径干净替换，同时透传同路径与显式规则以保持严格 `-EEXIST` 冲突契约）；`nm module unload`（及 `--all`）改用两阶段 `nm_del_state`——遍历前经 `NM_CMD_GET_LIST` 拉取当前 UID 范围的活动显式规则，按同锚点分组避免重复发送 `DEL` 返回 `-ENOENT`；对未加载规则重复卸载仍发一次 `DEL` 返回 `rc=1`（保持 `DEV-106` 契约），真实删除错误继续上报。

链接与驱动识别的历史实现提交：`0add79b28edc9100f8836bb44113d70d3131cf8d`（开发记录见本地 `Developer/reports/responses/2026-12-13-nomount-rule-symlink.md`）。**维护者记录（2026-12-22）**：规则末端软链接与 `nm_driver_type`（KPM）已随 `2.4.0-20261221` 完成独立审计并在 4.4／5.15／6.12 三内核实测通过；新版无 sysfs LKM 真机识别与 WebView GUI 仍属未覆盖。

- **规则来源末端软链接（KPM 2.3.1-20261213）**：跟进 [211804e](https://github.com/maxsteeel/nomount/commit/211804e1c1ea7b5c365e1c6c24bec4c47b91f7cf)。普通规则绑定链接本身，枚举报 `DT_LNK`，相对目标从虚拟父目录解析，断链可以发布。复用 KPM 的链接回调、权限检查和独立路径引用；未确认的链接类型在发布前拒绝。目录专用规则的例外见下方。
- **新版 LKM 识别（ZIP v2.3.1-20261213）**：适配 [510c4ac](https://github.com/maxsteeel/nomount/commit/510c4acea6f66c9aaf2b899f13dd58011f5218ed)。接口已连接且无 KPM 标识时，若 sysfs 模块目录已移除，可用 `/proc/modules` 唯一有效的 `nomount` Live 行确认 LKM。目录在但版本不可读或冲突仍显示类型未知；内建仍需版本与模块状态证据。协议号和构建计数不用于推断类型。

本轮批量操作与扫描优化的实现提交：`937c42d589a6307ebb43eca4d0249dec3c7071c6`。ZIP 候选身份及验证范围见本地 `Developer/reports/responses/2026-12-13-nomount-module-batch.md`。

- **批量加载与撤销（ZIP v2.3.1-20261213）**：回移 [3ce4299](https://github.com/maxsteeel/nomount/commit/3ce4299c32bf8034ea14f032e24e807c983e485b)。`metamount.sh` 恢复 UID 配置后只调用一次 `module load --all`，保留 `MODULE_DIR` 和本地开机回执。加载、撤销均支持 `--only` 和 `--targets`，按名称处理启用模块，逐模块发送尾批；一次调用只探测一次协议，单项失败继续处理并汇总报错。撤销在同次命令内按虚拟路径去重，单模块入口仍可显式处理停用模块。
- **模块扫描（同一 ZIP）**：采用默认遍历的绝对路径直装、目录项名称追加、opaque 目录流复用及[同分区别名去重](https://github.com/maxsteeel/nomount/commit/4df2637a9d9ea001fdab9e00eb45717efefd7611)。仅在同一轮也会遍历顶层分区且别名解析到该根时，加载／撤销跳过 `system/<分区>` 链接；只选 `system` 仍处理。显式目标和手动规则保持路径解析。上述两项已随 `2.4.0-20261221` 完成独立审计与 4.4／5.15／6.12 三内核实测。

- **WebUI 手动规则转储**：设置页「立即转储规则」和开机脚本共用本地 `nm_dump_rules`（`common.sh` 保留 `dump_all_rules_logcat` 兼容包装）。仅查询当前规则并写入 logcat；查询或写日志失败时显示失败，不修改规则。已随 `2.4.0-20261221` 完成独立审计并在 4.4／5.15 实机读回验证（6.12 命令返回 0，logcat 读回受系统日志策略限制；WebView 按钮交互未实机覆盖）。
- **软链接环（ZIP v2.3.1-20261209）**：回移上游 [de16944](https://github.com/maxsteeel/nomount/commit/de169447046b5c49d27c6a227d11a6895e6a7ec3) 的跳过语义。模块扫描遇到循环别名时输出转义后的路径并跳过该项，同批次的正常项继续处理；权限和 I/O 错误仍按原契约上报。load/unload 使用同一遍历与白化规则，列表不串入告警。手动指定一个不能解析的模块根仍报错。保留 v22/23、分区映射、JSON 格式、DEL 去重和已成功规则。
- **首页驱动类型（ZIP v2.3.1-20261209，本地适配）**：连接状态还是版本与隔离 UID 的只读探测；仅在当前探测有证据时标注 KPM、LKM 或内建，证据不足显示类型未知。不缓存类型，不影响安装、开机或 KPM 协议。

- **v2.3.1 配套 ZIP（Developer 更新）**：冻结用户态及 WebUI 输入至 v2.3.1，ZIP 版本为 `v2.3.1-20261119`；KPM 保持 `2.3.0-20261114`。采用路径与参数校验、首页和模块列表复用、应用列表缓存等上游变更；保留原列表 JSON 和本地标记、批次及协议契约。CLI 与 WebUI 适配绑定到同一冻结输入。Zig/musl 候选已通过 CLI 回归和实际 ZIP 的浏览器自检；实例、哈希及验证边界见开发记录（本地 `Developer/reports/responses/2026-11-19-nomount-v231-zip.md`）。独立审计与设备验证待对应角色执行。

- **dev 用户态增量（独立复核／实测完成，DEV-111 维护者已关闭）**：采用上游公共扫描／批次、单次模块元数据收集与每模块 `links`／`hasInjectable`；新列表向 WebUI 提供白化归属。同步上游所有模块路径的 shell 引用和 Material You 种子色检测。保留本地标记选择、DEL 去重／UID 范围、协议入口探测及成功规则保留；删除旧遍历器适配。源码 `b8868ef50aed42c9d82c5866ab028295a7964c54` 的 ZIP `nomount-zip-2.3.0-20261116+g45cbbcc2c8ae.zig0.17.1#2` 已完成独立审计（本地 `Auditor/proposals/2026-11-15-nomount-zip-20261116/report.md`）与真机聚焦验证（本地 `Tester/reports/2026-11-15-nomount-zip-20261116-device.md`）：纯白化模块显示已激活、计数为 1，混合模块计数为 3，DEV-106～109 回归通过。维护者已登记该 ZIP 为 `device-tested` 并关闭 DEV-111。实现与完整身份见本轮记录（本地 `Developer/reports/2026-11-16-nomount-dev-implementation.md`）。

- **主题与特殊字符补测（Tester 已完成，维护者已登记）**：上述 ZIP 在 XQ-DQ72／5.15.189 上完成浅色／深色主题取色采样，以及含空格、单引号模块 ID 的列表、标记落点与加载／撤销验证；结果见补测回执（本地 `Tester/reports/2026-11-15-nomount-zip-theme-shell-device.md`）。主动更换壁纸种子色未执行；4.4／6.12 内核与 fastboot 路径仍未覆盖。

- **DEV-110 点测报告更正（维护者已关闭）**：Tester 在 `aec70aba5ca147be890e069500eef1de278747c2` 追加报告 §九（本地 `Tester/reports/2026-11-15-nomount-add-del-point.md#九更正dev-110`），Developer 对照执行器与原始 CSV 独立确认，维护者登记关闭。三项口径更正与补充 p99 已完成，计数、延迟和 P4 记录保留；关闭回执（本地 `Developer/reports/2026-11-15-nomount-async-confirmation.md#后续状态dev-110-已关闭`）绑定更正后的报告身份。

- **异步退役（差分审计／点测完成，dynamic 已验收）**：`c69e4cb` 只保留 `nm_topology.c` 的原生 async 提交、RCU 等待与进程上下文释放。单项候选在 XQ-DQ72／5.15.189 的 A/B/A 点测中，DEL 返回延迟 p50 下降约 63%～92%，P4 删除可见性 100/100、旧 FD／重加通过；原 ADD p50 退步在本次点测未复现。维护者已登记 dynamic 验收，static 模板验收仍由维护者处理。原序列归因和尾延迟边界见结果采纳（本地 `Developer/reports/2026-11-15-nomount-async-confirmation.md`），不外推到其它内核。

- **DEV-108／DEV-109（独立复核／实测完成，维护者已关闭）**：CLI 将本地三阶段扫描改为父先子后的单次遍历，进入目录先决定标记，再处理子项；修复组合标记导致的 ENOTDIR。KPM 按规则记录自动父来源，允许显式规则升级自动骨架时接收新的 UID 排除集合，修复 EEXIST；其他显式规则冲突仍保留。真实 CLI 批次与生产拓扑联测、DEV-106／DEV-107 和 TST-004 自检通过。实现、候选身份与验证边界（本地 `Developer/reports/responses/2026-11-15-nomount-dev108-109.md`）。
- **DEV-107 空虚拟父目录回收（独立复核／实测完成，维护者已关闭）**：上游在最后一个子项删除后修剪规则全为虚拟目录的空父链；本地原先只修剪 automatic 且单规则父节点，导致已降级的显式目录残留。现已对齐上游条件，继续采用本地预先准备边界数组、统一发布和 RCU 退役机制。有子项或非虚拟规则的父节点保留；CLI 与协议不变。实现与候选身份（本地 `Developer/reports/responses/2026-11-15-nomount-dev107.md`）。
- **虚拟 backing 入口防护**：对应上游 [0548f9e](https://github.com/maxsteeel/nomount/commit/0548f9e0647283b141192df31a96f3d459e7bdc1)，[nm_alloc_rule](nm_rules.c) 按实际解析出的 inode 私有操作表身份拒绝 NoMount 虚拟来源；原生来源保持可用。
- **并发枚举位置恢复**：[nm_directory_nodes.c](nm_directory_nodes.c) 的 64 位 cookie 已加入 hash 片段恢复，compat 保留原编码与溢出检查。碰撞、零片段及锚点删除仍为尽力恢复，具体契约见 [开发约定](AGENTS.md#虚拟-backing-与枚举续读2026-11-15)。
- **模块管理迁入 CLI**：启动与 WebUI 共用 `nm module load/unload/list`，移除 shell 规则扫描流水线；采用静态 musl 构建，保留现有 NDK 构建入口。已接入扫描／批次失败传播、目录链接、白化／opaque 和模块列表处理，继续支持协议 22/23 与 UID 排除；加载顺序及自动父范围冲突已由上述 DEV-108／DEV-109 候选处理。用法与实现边界见 [开发约定](AGENTS.md#模块-cli2026-11-15)。
- 已同步 2.3.0 WebUI／CLI、名称文本构造、模块识别与缓存、规则日志入口；配套实现 22/23 探测。
- 已处理虚拟对象 mutation 防护、kernfs／伪文件系统边界、排除 UID 的 opaque backing 枚举及 `d_path` 当前路径显示；tmpfs 新 inode 边界独立修复。
- SUID／SGID 清除、非空 opaque 和 WebUI 失败传播已回移；本地已有范围边界检查、跨 superblock 查询、xattr 原生安全链和 RCU 退役机制。

根据维护者登记的审计与设备结论，DEV-104／DEV-105／DEV-106 已关闭。DEV-106 修复让模块卸载只发送加载会生成的路径，并按最终虚拟路径去重；真实删除错误继续上报。该 ZIP 已完成审计与 XQ-DQ72／5.15.189 复测。复测同时发现 DEV-107：退出码为 0，但含子文件的 opaque 目录卸载后残留虚拟目录；该项后续随 DEV-108／DEV-109 联合候选完成独立复核与同用例实测，维护者已关闭 DEV-107／DEV-108／DEV-109，并对基线 dynamic／static 模板登记相应范围的验收。

结论来源：DEV-104／DEV-105 审计检查点 `ee09c6b9f8a16a4d3f090642409bbbccca5ae564`、Tester 检查点 `4bf9380403ffc332d65ac9ce2f9b1e64536d2959`；DEV-106 的 审计报告（本地 `Auditor/proposals/2026-11-15-nomount-dev106-fix/report.md`）、实测报告（含判据 2 更正）（本地 `Tester/reports/2026-11-15-nomount-dev106-fix-device.md`），DEV-107／DEV-108／DEV-109 的 联合审计（本地 `Auditor/proposals/2026-11-15-nomount-dev107-109/report.md`）、实测（本地 `Tester/reports/2026-11-15-nomount-dev107-109-device.md`），以及 `metadata/modules/nomount.json` 的维护者关闭／验收登记。

### 待处理

2026-11-16 选定的上游增量已完成。DEV-111 与 ZIP dev 迁移的状态见上文；既有候选身份及交接见开发回执（本地 `Developer/reports/responses/2026-11-15-nomount-documentation-closeout.md`）。

**剩余未覆盖与后续验证（2026-12-22 维护者记录）**：`2.4.0-20261221` 动态版 KPM 与配套 ZIP `g7a0c7ca4feb4#1` 已完成独立审计与 4.4／5.15／6.12（Android 17）三内核真机验收，[nomount/release-check.json](release-check.json) 已同步更新。尚未覆盖的边界包括：`#27` 4.19 实机验证（`XQ-AT52` 基线 `pstore` 含 `Call trace` 依 C4 停测）、静态基线模板特化件实机测试、新版无 sysfs LKM 真机识别、APatch WebView 图形界面点击交互，以及 `trace_seq_to_user`／`bits_to_user` 实机复制后端。

- **DEV-117 发布 CLI（当前状态：`fixed`）**：[发布 CI](../.github/workflows/build-kpm.yml) 已使用 Zig 0.17.1／musl 构建静态 `bin/nm`，上传前用 `check_release_zip.py` 核对 [release-check.json](release-check.json) 中已登记为 `device-tested` 的字节。配套 ZIP `2.4.0-20261221`（`g7a0c7ca4feb4#1`）已完成 Android 17（`6.12.69`）真机执行验证并同步至发布清单；发版后核对 GitHub Release 实际下载的 ZIP 内 `bin/nm` 与已验收字节一致后关闭。

此前异步退役候选的 dynamic 已验收，实机覆盖限 XQ-DQ72／5.15.189，4.4／6.12 未覆盖；其 static 模板验收及最终交付手续归维护者。该结论不覆盖本轮末端软链接候选。

原联合实验的收益、代价与选择过程保留在采纳记录（本地 `Developer/reports/2026-11-15-nomount-perf-decision.md`）；新候选的差分确认（本地 `Developer/reports/2026-11-15-nomount-async-confirmation.md`）区分本次 ADD 未复现、原序列归因未定及 p99 尾部差异。读路径绝对耗时受原生对照漂移影响，未据此宣布提速。

### 有意保留的差异

- **扫描、列表与冲突（2026-12-21）**：不引入上游整目录缓存、`.remove` 优先策略及 `112955d` 二次重扫（其依赖吞掉 `EEXIST`；本地 KPM 已通过 `211804e` 直接支持断链发布）；沿用已验收的 DEV-108 标记顺序，流式处理首个内容项。本地 WebUI 仍消费完整 `links` 与 `rules` 并兼容外部注入模块计数。上游 [43d7b9a](https://github.com/maxsteeel/nomount/commit/43d7b9a4de4ff73708353a394f22236dd0844c86) 在模块加载时容忍 `EEXIST`；本地此错误还可能是显式规则范围冲突，不能当作成功。
- **启动防死循环脚本**：不迁入上游 `065159f` 的开机计数停用脚本；APatch 原生自带三次 bootloop 安全模式。
- **链接物化与目录别名**：不复制 LKM 的 `i_link` 指针。模块扫描按原约定进入目录链接；`OPAQUE`（含非空 `.replace`）仍跟随来源并要求真实目录。普通规则即使链接指向目录也保留链接。
- **控制错误码**：KPM 权限不足仍返回 `EPERM`，不跟随上游改为 `ENODEV`。
- **内核查找与生命周期**：上游 [0dc8b24](https://github.com/maxsteeel/nomount/commit/0dc8b24d025e88279bea53b846260cfde1c531ed) 避免在已有虚拟目录下查找原生父目录，本地已有 `nm_topology_has_directory_ancestor`。该变化不等待用户解锁或存储挂载。保留本地 inode／路径引用、属性与权限检查、哈希、枚举游标、缓存失效和 RCU 退役模型；不照搬 LKM 的缓存与直接调用优化或卸载屏障。

- **v2.3.1 之后的 KPM／LKM 差异**：master [#129](https://github.com/maxsteeel/nomount/commit/6849f00a342b80338fb4398765f75f014dbcd557) 解包虚拟 backing，dev 又调整 backing 替换后的重绑定；本地仍拒绝虚拟 backing、保留固定对象与旧 FD。上游 [#131](https://github.com/maxsteeel/nomount/commit/5f33211ea464a8e8b5fe7c22b79787dcc4f494e9)、[#133](https://github.com/maxsteeel/nomount/commit/c803cbf0ad2c2dce695cece50259c16d0a84361c) 和 [ADD 后失效缓存](https://github.com/maxsteeel/nomount/commit/30389557eafcbda50bfbe1a671e2f46810d163b9) 已有本地对应机制：backing 子项用 `vfs_path_lookup`，原生父目录持完整 `path`，拓扑发布后通过 `nm_topology_invalidate` 失效相关缓存。保留本地实现。
- **dev 的编译适配与读路径**：旧内核的 statx 回移修复 LKM 编译形参，Android 17／6.18 的符号命名空间解决 LKM 导入；本地用目标证据确认 ABI。节点合并、readdir 和 dentry 快路径、whiteout、只读共享 mapping／ioctl、`S_PRIVATE` 与 inode 属性改动涉及本地文件权限或生命周期，按具体目标和回归单独评估。本轮不替换 KPM 实现。上游启动锁、安装清除停用标记和 LKM 加载脚本继续与本地元模块分开维护。

- **启动锁与回执**：上游新增 flock→mkdir 锁及孤儿锁清理；本地 KPM 配套没有 flock／LKM 装载锁，保留当前启动与开机回执流程，不引入对应清锁机制。信号处理不扩大为清空成功规则。
- **固定 backing 身份**：删除或同名重建不自动换源，须删除规则再添加；上游会重新绑定。现有 FD 和 inode 保持原对象。
- **虚拟对象修改保护**：本地在公共 security_inode 前置入口拒绝相关 unlink、rmdir、link、rename；不以删除虚拟文件隐式删除规则，原生对象照常处理。
- **文件系统支持边界**：kernfs 和 debugfs／tracefs／bpffs／securityfs 拒绝建立代理；tmpfs 拒绝新建虚拟 inode，保留原生目录内直接 WHITEOUT。扩展支持须先完成对应生命周期适配。
- **配套协议与失败范围**：ZIP 接受已核对的 22/23/24（v24 启用多页批量，旧驱动自动回退 4 KiB 单页）；默认规则 UID 排除、成功规则保留及错误汇总继续沿用本地契约。普通运行日志仍写 `nomount.log`，规则转储另外接 logcat。
- **删除不存在的规则**：上游 DEL 对不存在的路径或 UID 范围返回 0；本地返回 `ENOENT`，供调用者区分匹配删除与未匹配。DEV-106 的 CLI 去重按此契约适配，DEV-107 保持该返回值。
- **虚拟来源错误码**：拒绝已有 NoMount 虚拟 inode 作为 backing 时，本地返回 `ELOOP` 表示递归来源，上游返回 `EINVAL`；拒绝范围均按虚拟 inode 身份判断。
- **规则范围扩展**：本地允许默认规则携带 UID 排除，显式规则相同 UID 范围但排除集合不同时返回 `EEXIST`；上游默认范围排除校验不同、同范围采用替换。自动父规则按来源标记允许升级，显式规则继续按此契约判断冲突。
- **模块目录标记顺序**：上游已采用目录入口检查，但先选 `.remove`，且目录白化后仍下钻；本地保留 DEV-108 已验收的优先级与子树选择。非空 `.replace`／opaque 优先于同目录 `.remove`；空 `.replace`／opaque 或单独 `.remove` 白化整个子树。load/unload 采用同一选择，避免依赖 readdir 顺序。
- **普通文件与 backing FD**：三项联合实验未建立 inode 缓存的独立收益，已恢复基线 `new_inode()`；目录已有缓存保留。各次 backing FD 独立打开，保持凭据、seek／ioctl 文件状态；不采用上游共享 FD。以后有针对性负载证据再评估，不维持必做迁移待办。
- **查找结构**：撤回实验 child_hint，保留基线 hash／Bloom／二分查找；本次未建立提示的独立收益，B3 无关前缀未命中也不经过该提示。不直接采用上游 inode 持有 leaf 或新版 buckets。
- **异步接入方式**：通过原生 async API 提交退役链，不复制配置相关的 work_struct 布局；不可用时沿用同步回收。生命周期与语义继续按本地模型维护。
- **KPM 架构**：静态／动态偏移与驻留生命周期独立维护。禁止运行时卸载是操作约束，不是内核中的拦截开关；更新或停用 KPM 通过重启生效。上游 LKM 装载、运行时卸载及操作表恢复流程只登记差异。

### 如何维护

本节是差异状态的唯一清单。发现移植实现与上游不一致时即登记，不只记录准备移植的功能；每项归入「待处理」「已处理」或「有意保留」。待处理写明影响与下一步；已处理注明实现提交与验证阶段，候选完成不等于问题关闭；有意保留说明取舍依据与适用边界。每次评估上游、移动 gitlink 或处理差异时同步更新，Developer 提供实现事实，维护者维护验收状态，独立结论引用对应角色记录。行为细节保留在模块开发约定中。分支前进后重新比较，不将本次快照称为最新状态。

## KPM 移植与配套适配

- 2026-12-15：根据 [kduyxqlc 在 #27 提供的样本分析](https://github.com/lzghzr/APatch_kpm/issues/27#issuecomment-7745338781)，
  KPM 动态版适配另一组控制入口寄存器分配，以及源锁缺少证据时的扩展属性只读路径。仅在删除、列举两条调用链同时通过核对时接入。
  这是 KPM 本地兼容处理，配套 ZIP、协议和静态布局沿用原约定。
- 2026-10-22：参照上游 `6564660d0d8b4e636676649573d63115ddcf3958` 和
  `e240bb031820fd3f7de5dadb007281b33bb70634`，修正 dentry 操作表与标志的发布顺序。
  KPM 保留自身完整操作表快照及驻留生命周期。
- 同步 v22 的 UID 范围、排除范围和 opaque 目录语义；规则仍使用本仓库的独立引用与进程上下文退役模型。
- ZIP 中的 CLI 生成副本增加 v22 协议探测，并修正上游默认规则单独使用 `--uid-excluded` 时的范围检查。
  冻结子模块不修改，实际构建的适配后源码与编译脚本随 ZIP 提供。
- 2026-11-08：选择性回移 `95cf3d013d4dfd888708df124c8a25aaf7ac2ebc` 的虚拟 inode
  SUID/SGID 清除语义，统一新建、属性返回、setattr 同步及缓存匹配。
  配套生成副本回移 `71883de7ab2e2468bbbaf78ef64ac44a33069531` 的非空 opaque 目录处理，
  及 `43ddd47b9dabf30b5f8249f6d08a1cd95dcbd297` 的 WebUI 操作失败传播，并检查 find 管道失败。
  当时上游 gitlink 冻结在 v2.2.0 基线，默认规则的 UID 排除行为保持。

- 2026-11-12：配套启动按上游的非事务规则语义保留成功项，普通添加／扫描错误汇总返回，
  诊断列表失败不清空规则；UID 恢复仍先于发布。KPM 在实际拓扑发布边界准备 xattr 接入，
  仅直接原生父目录内、不新增虚拟父链的纯白化跳过无关接入。上游 gitlink 与 v22 线协议不变。

- 2026-11-14：冻结 gitlink 升至 v2.3.0-720。ZIP 采用新版 CLI、WebUI、路径解析；
  删除已由上游包含的非空 opaque 文本补丁，支持 v22/v23 探测，保留默认规则 UID 排除与失败状态传播。
  KPM 接入虚拟对象 mutation 安全检查、kernfs 目标拒绝和 blocked UID 的 opaque FD 回源。
  mutation 使用公共 security_inode 前置入口，覆盖跨父目录 hardlink、RENAME_EXCHANGE 和虚拟目标父目录；
  仅修改原生父目录 i_op 的上游方案不能覆盖全部路径。普通原生操作保留。
  规则列表通过 `d_path` 显示已绑定 backing 对象的当前路径；重命名后随对象更新，删除后保留原对象及原生 ` (deleted)` 注记。
  同名重建不自动换源，须删除对应规则后重新添加。该轮尚未采用 backing 自动重绑定、普通文件与 backing FD 缓存、hash cookie 恢复和异步回收。
  TST-004 修复在发布与物化层拒绝 tmpfs 目标的新建虚拟 inode，保留原生目录下的直接 WHITEOUT。

- 2026-11-15：按差异清单完成虚拟 backing 入口防护、64 位枚举续读恢复及配套模块 CLI 迁移，候选状态见上文。配套 gitlink 升至 `611f2420abfd49c716e7e1ca685a7b6143eb2cae`；ZIP 独立更新至 `2.3.0-20261115`，KPM 版本与协议保持。

- 2026-11-16：配套 gitlink 升至 `00e7c5d4fdbf1e58decea3522b8eb7207a46d413`，ZIP 更新为 `2.3.0-20261116`；统一扫描和列表格式、白化归属、路径引用与主题检测已迁移，本地合同差异见清单。KPM 源码与版本保持。
