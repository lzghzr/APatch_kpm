# 上游基线与差异

- **上游**：[maxsteeel/nomount](https://github.com/maxsteeel/nomount) `v2.4.1`，冻结提交 `76dd549067e6b17eab588fd16cb88984cbe1f517`。父仓库通过 `nomount/upstream/nomount` 的 gitlink 固定该版本。配套 ZIP 以此为输入应用本地补丁，KPM 以此为对照独立维护。
- **上游内核**：[`kernel/src/nomount.c`](https://github.com/maxsteeel/nomount/blob/76dd549067e6b17eab588fd16cb88984cbe1f517/kernel/src/nomount.c) 与 [`kernel/src/nomount.h`](https://github.com/maxsteeel/nomount/blob/76dd549067e6b17eab588fd16cb88984cbe1f517/kernel/src/nomount.h)。
- **协议**：上游 `NOMOUNT_BASE_VERSION = 24`，KPM 使用 v24，配套 ZIP 兼容 v22／v23／v24。

## 当前差异清单

[待处理](#待处理) · [已处理](#已处理) · [有意保留的差异](#有意保留的差异) · [如何维护](#如何维护) · [来源与许可证](#来源与许可证)

### 比较基线

2026-12-28（PST）核对时，上游 `master`、`dev` 与标签 `v2.4.1` 指向同一提交。[相对 v2.4.0](https://github.com/maxsteeel/nomount/compare/950d2ca6193d26fcd460e39397c31758e04d06ae...76dd549067e6b17eab588fd16cb88984cbe1f517)，命令与载荷布局不变，无排除项的全 UID 规则改用默认键。配套 ZIP 修订于 2026-12-28，以下实现与验证状态截至 2026-12-29。

**`2.4.1-20261228`：维护者有条件接受修复版动态 KPM 与原 ZIP 的组合。** 实测限 Sony XQ-DQ72、Android 15、SELinux Enforcing、内核 `5.15.189-android13-8-00016-g51bba4309aac-ab14546557`。静态模板仅通过离线核验。原组合与修复组合的[验收与证据](#验收与证据)分列如下。

### 待处理

下列事项来自验收记录 §四和 T4 §五。扩大支持范围时，须补齐对应证据。

| 范围 | 尚未确认的影响与下一步 |
| --- | --- |
| 定位锁（`AUD-NM241-02`） | 逐条核对目标内核进入 `nm_llseek` 时是否持有 `f_pos_lock`。双 FD 交错测试通过，不能证明所有调用路径均持锁。 |
| 启动与消费域 | `MoveCertificate` 只在 shell 域回读。需检查 `system_server`、`conscrypt`、`artd`、`untrusted_app` 等实际消费域，直采启动期 `metamount.sh` 底层 `nm` 退出码。电池驱动告警另缺未加载 KPM 的启动对照。 |
| 规则与界面 | 尚需在真实 `/data/adb/modules` 全量加载时验证系统分区别名去重，在旧驱动上对照 `DEV-137`，并在 APatch WebView 原生后端验证部分失败与重试。 |
| 内核与变体 | 静态模板须先特化再上机。2.4.1 未在 4.4、4.19、6.12 或其他机型回归；旧版结果只对原实例有效。 |
| 交付 | 实测 KPM 与 ZIP 分属两个源码提交。发布时须从同一交付提交构建两者，执行[同源合并](tools/release_zip.py#L67)和[配套包校验](../tools/check_release_zip.py)。[发布校验清单](release-check.json)已登记实测 ZIP（`device-tested`，36 条目）。 |

此前仍缺真机证据的项目：[#27](https://github.com/lzghzr/APatch_kpm/issues/27#issuecomment-7745338781) 的 NX659J 样本仅作离线验证，需在目标机确认注册、加载与规则发布。另一台 4.19 设备 XQ-AT52 因基线 `pstore` 有 `Call trace`，依 C4 停测。无 sysfs 的新版 LKM 识别、`trace_seq_to_user`／`bits_to_user` 后端多页回写也需在对应目标上验证。

### 已处理

#### 验收与证据

| 组合 | 独立审计 | 真机验证 |
| --- | --- | --- |
| 原动态 KPM + ZIP（`391b3436`） | `NM-241-A1` 通过 | T1 升级首启 **FAIL**；目录同步后 T2 正常启动与隔离回归通过。T3 在真机 WebView 上使用模拟后端，三项通过。 |
| 修复版动态 KPM（`ce3795bf`）+ 原 ZIP | `NM-241-A2` 隔离重编动态件、静态模板与布局 JSON，均与归档逐字节一致；独立生产 C 测试 10/10 通过 | T4 重启加载 `rc=0`、`nm_load_status=0`，47 条规则和 49 项 UID 与基线一致。聚焦探针 **19/19 PASS，0 FAIL，0 SKIP，另有 3 OBS**（零写 1 条、外部改源 2 条）。 |

<details>
<summary>2.4.1 构建身份与报告索引</summary>

原 KPM 与配套 ZIP 源码为 `391b3436fa022c02de9b471a37adfb218a90030c`；修复版动态 KPM、静态模板及布局源码为 `ce3795bf4ab2e6e5a78c254f0cfe68a9f92ee391`。

| 对象 | instance_id | SHA-256 |
| --- | --- | --- |
| 原动态 KPM（T1～T3） | `nomount-2.4.1-20261228+gab96dd46df60.rb6970dfa.kp48c21d7.gcc12.2.1-aarch64-none-elf#1` | `46d68793eea2e9f4b4954c06c7a08a9c05f93ddd8c61eda424415b4c17ee5867` |
| 修复版动态 KPM（T4） | `nomount-2.4.1-20261228+gd3720b29a1a5.re1a37c6a.kp48c21d7.gcc12.2.1-aarch64-none-elf#1` | `369d3c10de4f98ec7f5a6a1207c2bd73b72f30dcd17887a7727ceffde8473943` |
| 配套 ZIP（T1～T4） | `nomount-zip-2.4.1-20261228+gd786aedb7962.zig0.17.1#1` | `c7d8ae68236e575bec81e51b1300db638a072c2b4ec0bf8c183165ee94e1cc82` |
| 静态模板 | `nomount-2.4.1-20261228_baselines+gd3720b29a1a5.r73b0b090.kp48c21d7.gcc12.2.1-aarch64-none-elf#1` | `ff580e7403274cf14ebc6433a565272c132866880f486a9784e0a48fc3bc0b79` |
| 静态布局 `.kpm.json` | 同静态模板 | `dc201a1cf7418b0994c048f611af53c8b24b83813047344a59b789a65465f33b` |

以下记录保存在本地 `dev` 或维护者归档中，不随 `main` 发布。维护者的验收记录 §二、§三分别列出独立证据和问题单处置；截至验收日，尚未签名交付或发布。

- 维护者：`docs/records/2026-12-29-nomount-v241-acceptance.md`、`docs/records/2026-12-29-nomount-v241-ruling-and-dev-request.md`。
- 开发回执：`Developer/reports/responses/2026-12-28-nomount-v241.md`、`Developer/reports/responses/2026-12-29-nomount-fionread-a.md`。
- 专项分析：`Developer/reports/responses/2026-12-29-nomount-fionread.md`、`Developer/reports/responses/2026-12-29-nomount-tst008.md`、`Developer/reports/responses/2026-12-15-nomount-issue27-control.md`。
- 独立审计：`Auditor/reports/2026-12-28-nomount-v241-audit.md`、`Auditor/reports/2026-12-29-nomount-v241-aud-nm241-01-tst008-review.md`、`Auditor/reports/2026-12-29-nomount-v241-a2-audit.md`。
- 真机报告：`Tester/reports/2026-12-28-nomount-v241-XQ-DQ72-revised.md`、`Tester/reports/2026-12-29-nomount-v241-XQ-DQ72-T2.md`、`Tester/reports/2026-12-29-nomount-v241-XQ-DQ72-T3.md`、`Tester/reports/2026-12-29-nomount-v241-XQ-DQ72-T4.md`。

</details>

#### 普通文件长度与定位

**`AUD-NM241-01` 已由维护者关闭。** `ce3795bf` 补齐了上游 [5815bc0](https://github.com/maxsteeel/nomount/commit/5815bc07077b727c11b7a7909543c645baa4940b) 的两处长度同步（A 层），通过增量审计和 T4 复测。打开后外部改源仍有[共同限制](#打开后外部改源)（B 层）。

- **打开（A1）**：[上游直接读和打开 backing 两条路径](https://github.com/maxsteeel/nomount/blob/76dd549067e6b17eab588fd16cb88984cbe1f517/kernel/src/nomount.c#L1080-L1108)都刷新长度。[KPM](nm_file.c) 始终打开独立 backing，成功后从该对象取长度。T4 复用缓存 inode 重开后立即查 `FIONREAD`，4/4 与源一致，位置不变。
- **同步写入（A2）**：与[上游写入回调](https://github.com/maxsteeel/nomount/blob/76dd549067e6b17eab588fd16cb88984cbe1f517/kernel/src/nomount.c#L1177-L1192)一致，仅在返回正数时刷新。零写和失败写不刷新。T4 写入组 8/8 通过；外部截短后零写仍读到旧值，另记 1 条 OBS。
- **定位（`391b3436`）**：复用已打开的 backing，成功后才更新位置。`SEEK_END`、`SEEK_DATA`、`SEEK_HOLE` 刷新普通文件大小，`SEEK_SET`、`SEEK_CUR` 不刷新。T4 覆盖增长、截短、稀疏定位、超过 4 GiB 的偏移和失败保位。
- **并发（`ce3795bf`）**：旧采样值曾覆盖另一 FD 发布的新值。[原子比较交换和一次复查](nm_offsets.c)处理了已复现的交错。T4 四线程各 400 次无报错，停稳重开后长度一致；并发截短恰好回到原值时仍可能短暂读到旧值。
- **`AUD-NM241-02` 部分复核通过**：复制、比较大小与时间时单独原子访问 `i_size`，两种时间布局通过离线复核。`setattr` 成功后同步大小与时间，`getattr` 只填返回属性。定位锁仍[待核对](#待处理)。

#### 规则与 WebUI

维护者已关闭 `DEV-133`、`DEV-134`、`DEV-136`、`DEV-137`。以下为 `391b3436` 的实现与验证范围，T4 沿用该 ZIP。

- **全 UID 与别名撤销（DEV-137、DEV-133）**：[控制入口](control/nm_control.c)按[上游 b80b8d5](https://github.com/maxsteeel/nomount/commit/b80b8d5a94347625a478701ea3e8d72c6ea2b972)统一 ADD／DEL 的键：仅无排除项的 `--uid-range all` 等同默认规则。同路径后加的会替换先前的，指定 UID 的规则仍可并存。[CLI](tools/cli-module.patch) 先找精确范围；仅当请求为无排除项的全范围、且组内没有精确记录时，才按默认编码核对路径和归属。DEL 仍发送原范围。T2 隔离实测跨模块双别名 5 档作用域均只撤销选中模块，同模块双别名也通过；旧驱动仅离线对照。
- **主题重开通过（T2 §6）**：配套 ZIP 接入鲜艳／中性配色、缺译回退，补齐中文开关与无障碍标签。真机 APatch WebView 切至浅色，退出重开仍为浅色；深浅两套主题均显示 5 张已激活模块卡，共 47 个文件。
- **撤销恢复与计数（DEV-134、DEV-136）**：T3 在真机 APatch WebView 接入模拟后端。撤销、恢复部分失败后可在同一页面重试；完整／短路径计数重绘和重开后仍为 3、3、3、2；`foo`／`foo_bar`、`alpha`／`alpha-ext` 互不串项。未向真实 CLI／KPM 注入故障。模拟首页与排除项命令匹配不完整，部分截图仅核对哈希和焦点（T3 §3）。

#### APEX 升级首启

**`TST-008`：维护者裁定 `wontfix`，仅限升级首启窗口。** 当元模块先加载、第三方模块稍后才清理旧 APEX 目录时，首启仍可能报 95。保留 tmpfs 保护、报错和已成功的规则，目录同步后次启可恢复。

- **T1 保留 FAIL**：`MoveCertificate` 报 `errno 95`、`nm_load_status=1`，43 µs 内 5 次拒绝在 tmpfs 新建 inode。`metamount.sh` 失败 629 ms 后，`MoveCertificate/post-fs-data.sh` 才开始将 Conscrypt 目录从 `@373041220` 换为 `@373041480`。时序支持旧目标缺失后回落到 tmpfs 的 `/apex`；日志未直录被拒路径，真机未重放升级窗口。第 4 条 `Call trace` 来自电池驱动，单列为环境记录。
- **T2 正常启动通过**：目录同步后重启，`nm_load_status=0`，无 `errno 95`，规则 47/47；shell 域回读无版本和当前版本路径 10/10。维护者核对 T2、T3 的 UID 记录，均为 49 个元素（含方括号共 51 行），保留重复项排序后一致。
- **重开条件**：无旧 APEX 残留的正常启动再报 95；非 `/apex` 的 tmpfs 路径报 95；该窗口导致已成功规则丢失、设备异常或真实消费者不可用；扩展 tmpfs／shmem 完整生命周期支持。

### 有意保留的差异

#### 打开后外部改源

**`AUD-NM241-01` B 层：与上游共有的限制，维护者裁定 `wontfix`。** 普通文件打开后，若外部直接改动源文件，首次 `FIONREAD` 仍可能按旧长度计算剩余字节数。下一次打开、同步写入返回正数、`setattr` 成功或 END／DATA／HOLE 定位成功时才会刷新。

目标内核的 VFS 直接计算外层 `i_size - f_pos`，绕过[模块 ioctl 回调](https://github.com/maxsteeel/nomount/blob/76dd549067e6b17eab588fd16cb88984cbe1f517/kernel/src/nomount.c#L1194-L1207)。上游 v2.4.1 仅作源码对照，未上机。为避免全局拦截开销及别名、回收竞态，KPM 不接管全局 ioctl，也不跟踪全部外部改动。

| 首次查询（虚拟／源，字节） | T2 原组合 | T4 修复组合 |
| --- | --- | --- |
| 外部增长，位置 0 | 1024／640 | 256／640 |
| 外部截短，位置 100 | 540／156 | 924／156 |

两次实测均在成功 `SEEK_END` 后回到原位置再查时与源一致。目标内核分派路径变化、上游提供安全委托机制，或陈旧长度导致崩溃／越权时重开。

#### 控制协议与规则

- **批量传输**：v24 以 16 字节 `nm_key_payload` 描述最高 1 MiB 载荷。为兼容 KernelPatch 的不同复制后端，KPM 按不超过 4096 字节分片回写，非输出命令只回写 28 字节头部。缺少 `vmemdup_user` 时返回 `EOPNOTSUPP`，CLI 回退 4 KiB 单页；旧驱动也走单页。权限不足返回 `EPERM`，与上游 `ENODEV` 区分。
- **范围与冲突**：默认规则允许 UID 排除。上游同范围可替换；本地显式规则同范围但排除集合不同，返回 `EEXIST`，防止静默覆盖。自动父规则另记来源，升级为显式规则时可接收新的排除集合。隔离开关独立于 UID 表判断，不依赖上游静态分支。
- **删除与列表**：上游 DEL 未匹配返回 0；本地返回 `ENOENT`，让调用方区分成功与未匹配。列表只展示显式规则，CLI 从 0 开始原样回传内核游标，不依赖上游桶内分页实现。此游标与目录 FD 位置无关。

#### 来源绑定与文件系统

- **固定来源**：[上游](https://github.com/maxsteeel/nomount/blob/76dd549067e6b17eab588fd16cb88984cbe1f517/kernel/src/nomount.c#L2323-L2368)尝试解开虚拟来源，无法取得有效 backing 时返回 `EINVAL`；[KPM](nm_rules.c) 按 inode 身份直接拒绝虚拟来源，返回 `ELOOP`。上游可重新绑定，KPM 保留独立 `path`，列表用 `d_path` 显示重命名后的路径或 ` (deleted)`。同名重建后须删规则再添加才能换源；已有 FD 和 inode 仍指向原对象。
- **普通文件**：每次打开独立 backing FD，保留各自的凭据、位置和 ioctl 状态，不共享 FD，也无 overlay／tmpfs 直接读例外。普通文件沿用 `new_inode()`，目录缓存按绑定与属性核对。联合实验未证明普通文件 inode 缓存的独立收益。
- **只读文件系统属性**：上游在 EROFS／SquashFS 上从虚拟 inode 生成属性，时间取自根 inode。本地 [superblock 布局](nm_structs.h)只核实到 `s_magic`，旧版 kstat 也缺少共同的 attributes 字段。沿用 [backing getattr](nm_inode.c) 和身份字段修正，不猜测 `s_root`；时间与属性位可能不同。
- **虚拟对象保护**：公共 `security_inode` 入口拒绝涉及虚拟对象的 unlink、rmdir、link 和 rename，覆盖跨父目录操作；删除虚拟文件不隐式删除规则。原生对象沿原路径处理。虚拟 inode 清除 SUID／SGID，安全上下文沿用[来源 SID 校验](nm_security.c)；上游另一套 `lsm_context` 签名需按目标另验。
- **代理与白化**：kernfs、debugfs、tracefs、bpffs、securityfs 拒绝建立代理。tmpfs 缺少完整的 shmem 生命周期支持，拒绝新建虚拟 inode；只在原生目录下直接白化、无需新建虚拟父链时允许 WHITEOUT。见 [APEX 升级首启](#apex-升级首启)。
- **扩展属性**：动态版依据 [kduyxqlc 在 #27 提供的样本](https://github.com/lzghzr/APatch_kpm/issues/27#issuecomment-7745338781)适配控制入口的另一种寄存器分配。该布局缺少源 inode 锁证据时，须同时核对删除与列举调用链并满足[只读条件](AGENTS.md#xattr-删除与-syscall-列表入口)，才能保留读取和列举、拒绝设置与删除。静态布局和协议不变。

#### 查找、枚举与生命周期

- **查找**：[子项查找](nm_rules.c)对至多两项直接比较，更多项用随容量增长的 Bloom 表、完整哈希和二分查找。启动时优先使用随机盐，不可用或为零时用固定值。缺少独立收益证据，未采用固定过滤器、`child_hint`、inode 持有叶节点或新版分桶。
- **路径与缓存**：已有虚拟目录祖先时跳过原生父目录查找，不等待用户解锁或存储挂载。原生父目录持完整 `path`，子项经 `vfs_path_lookup` 查找，区分 `ENOENT` 与其他错误。[拓扑](nm_topology.c)发布后使相关缓存失效。删除末项后修剪仅含虚拟目录规则的空父链，保留有子项或非虚拟规则的节点。
- **目录续读**：上游采用每个打开文件的游标与小整数位置，需接管目录 `private_data`、seek 和 release。KPM 沿用[逐项检查与位置恢复](AGENTS.md#虚拟-backing-与枚举续读2026-11-15)。原生回调成功不一定到达 EOF，本次未透传原生条目时才追加虚拟项，可能多读一次。64 位用 hash 片段恢复，碰撞、零片段或锚点删除时可能遗漏或重复；compat 保留溢出检查。
- **回收**：管理锁释放后，原生 async 在进程上下文等待 RCU 并释放退役引用，API 或内存不可用时同步回收。避免复制随配置变化的 `work_struct` 布局。命令成功表示规则已发布或撤销，后台回收可能尚未完成。[历史点测](AGENTS.md#性能试验采用2026-11-15)仅限当时的动态件与 XQ-DQ72，不外推吞吐或尾延迟。
- **KPM 驻留**：动态推导和静态布局均按目标证据核对 ABI，LKM 的写回、`iterate` 编译探测和符号导入方案不直接适用。保留完整操作表快照与驻留生命周期，不迁入 LKM 卸载和操作表恢复流程。禁止运行时卸载是操作约束，内核没有拦截保证；更新、停用均须重启。

#### 配套 ZIP、模块扫描与 WebUI

- **启动与失败范围**：启动脚本恢复 UID 后调用一次 `module load --all`，沿用 `MODULE_DIR`、版本日志与开机回执。普通扫描或添加失败时保留成功规则、继续处理并汇总报错。普通日志写入 `nomount.log`，手动与开机转储共用 `nm_dump_rules` 写入 logcat。KPM 没有 LKM 装载锁，不引入其孤儿锁清理；启动循环保护沿用 APatch 安全模式。
- **链接**：普通规则保留来源末端软链接（含断链），枚举为 `DT_LNK`，相对目标从虚拟父目录解析，不复制 LKM 的 `i_link`。未确认的链接类型在发布前拒绝。模块扫描仍进入目录链接；OPAQUE（含非空 `.replace`）跟随来源并要求真实目录。扫描遇循环别名只告警并跳过该项，显式模块根无法解析仍报错。
- **标记顺序（DEV-108）**：[加载和撤销](AGENTS.md#模块-cli2026-11-15)共用父先子后的流式遍历，避免整目录缓存和枚举顺序差异。上游先选 `.remove`；本地非空 `.replace`／opaque 优先，空 `.replace`／opaque 或单独 `.remove` 白化整个子树。缺少 xattr 与权限、I/O 错误分别处理。断链可直接发布，不用吞掉 `EEXIST` 的整模块重扫。
- **别名去重（TST-006／TST-007）**：以最深已存在父目录的设备号、inode 号和相对后缀识别同一目标。加载时同模块跳过重复别名，跨模块复用首条虚拟路径，同路径仍执行冲突检查。仅当本次也扫描顶层分区且 `system/<分区>` 指向该根时跳过重复遍历。
- **撤销归属**：目标相同不代表属于同一模块。撤销时重扫当前目录，按活动规则的范围、路径与实际来源核对归属，再按组去重。重复卸载仍报 `ENOENT`（DEV-106）。不恢复历史归属；同路径同范围的白化无来源可区分。详见[撤销与恢复约定](AGENTS.md#配套-zip-撤销与恢复2026-12-23)。
- **计数与恢复**：上游在 CLI 计算 `fileCount`；本地保留 `mods`（含 `root`、`links`）与 `rules`，由 WebUI 统计。仅直接匹配落空且扫描到同 ID 标准模块根时，才把 [#28 的短路径](https://github.com/lzghzr/APatch_kpm/issues/28#issuecomment-8003504561) `/adb/modules/<id>/…` 计入 `/data/adb/modules/<id>`，不改写规则或据此授权删除。外部模块只在当前页面保留已撤销、未恢复的规则，重开不保留会话。
- **驱动识别**：WebUI 通过 `nm_check_api` 探测连接，按本次证据区分 KPM、LKM 和内建，不凭协议号推断。无 KPM 标识且 sysfs 模块目录已移除时，可用 `/proc/modules` 中唯一有效的 `nomount` Live 行确认 LKM，证据冲突时显示未知。
- **构建**：[发布 CI](../.github/workflows/build-kpm.yml) 用 Zig 0.17.1／musl 构建静态 `bin/nm`，另保留 NDK 入口。

### 如何维护

本文件是当前差异的唯一清单。评估上游、移动 gitlink 或改变实现时，重新核对基线，按事项原位更新：

- **待处理**写影响与下一步；**已处理**写实现提交、独立复核、实测和验收阶段；**有意保留**写取舍与适用边界。状态变化时移动原条目，仍有效的限制和重开条件须保留。
- Developer 更新实现事实，维护者登记验收和问题处置。详细判据、过程数据与结论归对应角色的报告，清单只留摘要、实例身份和证据入口。
- 切换基线时移除已对齐且无剩余影响的旧项。历史对照与旧版状态查 `git log -- nomount/UPSTREAM.md`，发布变更见 [KPM 更新记录](README.md#更新记录)和 [ZIP 更新记录](module/CHANGELOG.md)。不逐版追加对照表或另建待办清单。超过 30 KB 时检查是否有重复条目或可移出的历史过程，保留仍有效的差异。

## 来源与许可证

上游 README 声明 `kernel/` 为 GPL-2，其余部分为 GPL-3；根目录保留上游 LICENSE。移植文件保留来源与适用许可证。

KPM 的内核实现整体沿用 GPL-2.0-only；线协议取自 GPL-2 的 `kernel/src/nomount.h`。公共辅助代码中 GPL-2.0-or-later 的部分在本 KPM 中按 GPL-2 使用。许可证全文见 [上游内核许可证](upstream/nomount/kernel/LICENSE)。

配套 ZIP 的用户态工具、脚本与 WebUI 沿用 GPL-3.0-only，包内附完整许可证、适配后的用户态源码、补丁及编译脚本。KPM 与 ZIP 分开构建，通过 keyring 系统调用通信；GPL-3 用户态实现不链接进 KPM。

原作者：maxsteeel。KPM 移植与配套改造：Codex（OpenAI，AI 开发贡献）。上游其他贡献者的署名保留；配套修改范围和日期见 [来源说明](module/NOTICE.md)。
