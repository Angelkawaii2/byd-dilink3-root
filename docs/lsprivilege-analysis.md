# LSPrivilege 调研报告

对象：<https://github.com/LSPosed/LSPrivilege>（Apache-2.0）
对照设备：QCM6125 trinket / Android 10 (API 29) / `4.14.117-perf` / BL 已解锁

---

## 1. 它是什么

LSPrivilege 是 LSPosed 把 GhostLock（CVE-2026-43499）**工程化、产品化**之后的版本：
不再是“每个机型一个 PoC 仓库”，而是一个可安装的提权 App + 可扩展的 profile 体系。
仓库 credits 里写得很清楚，它基于 NebuSec/CyberMeowfia、JoinChang/ghostlock-oneplus、
x-spy/CVE-2026-43499-popsicle。

它的目标不是“root 完给你一个 shell”，而是：

> 拿**临时 root** → handoff 给 KernelSU / SukiSU / APatch 的 `ksud` / `apd` → 加载 root 模块

所以它是“**免刷机、每次开机跑一次、重启即失效**”的路线，正好对应锁 BL/不愿刷机的人群。
（公开报道也称 GhostLock App 的仓库已迁到 LSPosed 名下并改名 LSPrivilege。）

## 2. 架构与执行模型

三层：

| 层 | 位置 | 说明 |
|---|---|---|
| Android | `app/` | Kotlin/Compose UI、HOCON profile 解析/合并、Shizuku UserService、日志 |
| Native | `src/core/` | C++23 攻击 runtime，产物是可执行 ELF（不是 JNI） |
| Extractor | `tools/extract_rs/` | Rust：`boot.img` / OTA / URL → `--format conf`（PRIV1 profile） |

执行流程（`AGENTS.md` 原文）：

```
W1（SELinux）→ W2（凭据 / uid 0）→ W3（seccomp）→ handoff 给 root child → ksud 加载模块
```

- 走 **Shizuku**（以 shell 身份跑）没有 seccomp 过滤，**W3 直接跳过**；
- 纯 `adb shell` 跑 native 也一样跳过 W3；
- 没有 `ksud`/`apd` 时，W1/W2 仍能给 uid 0，只是不加载模块。

匹配规则很硬：

> 内核按精确 `uname -r` 匹配 HOCON profile，未匹配即拒绝运行。

profile 是 HOCON，内置在 `app/src/main/assets/kernel_profiles/`（`index.conf` 索引 +
`<uname-r>.conf` 每版本一份），也可以 App 内导入：
“Parse OTA link / Parse local image (boot.img) / Import offsets.conf (v2)”。

## 3. 支持范围（本仓库实测）

- 内置 profile 共 **94 个文件 / `index.conf` 里 88 条 release**；
- **最低内核 5.10.236**，其余是 5.15 / 6.1 / 6.6 / 6.12；
- 模板只有 `kernel-5.x` / `kernel-6.1` / `kernel-6.6` / `kernel-6.12`；
- **整个仓库没有 4.x 的 family、模板或 profile**；
- 支持列表里没有任何 4.14 机型（4.14 机型的请求 issue #571 Redmi 9、#547 Poco X3 Pro 均已被关闭）。

## 4. 对你这台设备：三层门槛，逐层加码

### 门槛一：APK 装不上（最硬）

```
app/build.gradle.kts:  minSdk = 31
```

设备是 **Android 10（API 29）**，LSPrivilege 要求 **Android 12+（API 31）**。
APK 直接 `INSTALL_FAILED_OLDER_SDK`，连界面都打不开。

### 门槛二：没有 4.14 profile，且规则上不允许

`docs/kernel_profiles/PROFILE_SCHEMA.md` 明确：

| 字段 | 约束 |
|---|---|
| `kernel_major` | **5 或 6**，用于地址解析和 sanity check |
| 模板 | 只有 5.x / 6.1 / 6.6 / 6.12 |

即使你手写一个 `release = "4.14.117-perf"` 的 profile，也落在 schema 允许范围之外。
（native 侧其实只是把 `kernel_major` 序列化，没有强制校验；校验在 App 的 Kotlin 侧。
所以“绕过 App、直接跑 native”理论上能跳过这条，但那就进入门槛三。）

### 门槛三：提取器推导不了 4.14 的 select_stack 几何

`tools/extract_rs/src/analysis.rs`：

```rust
let pselect = match (input.allow_disasm, input.btf) {
    (false, _)        => NotAttempted("--no-disasm"),
    (true,  None)     => NotAttempted("no embedded BTF"),   // ← 你的内核命中这条
    (true,  Some(btf))=> derive_pselect_layout(... btf ...),
};
```

`derive_pselect_layout` 的签名要求 `btf: &Btf`。而你的内核：

```
CONFIG_DEBUG_INFO_BTF  is not set
```

→ 没有 BTF → `pselect_derived = false` → `suggest()` 里 `major == 4` 不命中任何分支
→ 返回 `(None, Low, "no verified family and no derivable route; pass --route once confirmed")`。

也就是说：**用官方提取器跑你的 boot.img，得不到可用的 route 建议，select_stack 的 pselect/waiter
栈几何也无法自动推导**。这正是 4.14 + 无 BTF 的组合踩空的地方。

### 补充：三条 route 的时代也不对

| route | 依赖 | 适配内核 |
|---|---|---|
| `tcp_zerocopy` | `TCP_ZEROCOPY_RECEIVE`（4.18+ / 5.x） | 5.x、6.1 |
| `multicast_waiter` | `ip_mc_msfadd` / `ip_mc_source` 路径 | 5.15 |
| `select_stack` | pselect/futex 栈几何（需要 BTF 推导） | 5.x / 6.6 / 6.12 |

没有一条是为 4.14 设计的。

---

## 5. 想把 LSPrivilege 用到 4.14.117 上，得做什么

### 路线 A：native-only（工程量小，但不保证能通）

1. `make -C src API=29` 重新编译 native（默认 `API ?= 35`）；
2. 手写一份 4.14 profile，`kernel_major = 4`；
3. `./gradlew exportKernelProfiles` 或者自己组 PRIV1 二进制；
4. `adb push` 后 `adb shell /data/local/tmp/lsprivilege --load-prebuilt-profile profile.bin`。

优点：绕开 APK 的 minSdk 和 Kotlin 校验。
风险：`select_stack` 的 `waiter_shift`、`kernel_phys_load`/`kernel_phys_offset` 都得自己实测；
native 里其它 5.x/6.x 假设（credential template、W3 seccomp 路径）未必适配 4.14。

### 路线 B：正式 port（工程量大，但这是项目认可的方式）

按 `docs/kernel_profiles/README.md` + `AGENTS.md`：

1. 加 4.x family（`kernel_struct_macro`、`kernel_layout_verified`）；
2. 加 `4.14` 模板与 profile；
3. 让 `select_stack` 的 pselect 几何支持**无 BTF** 推导（参考 aresin 的 canary 扫描法）；
4. 放开 `kernel_major ∈ {5,6}` 校验；
5. 真机门禁（冷机、固定 CPU、单 route、多次复跑）。

这不是“填个 config”，是改代码；项目自己的规则要求 L 级改动先出设计文档并获认可。

---

## 6. 好消息：你要填的字段，上一轮基本都提取出来了

LSPrivilege 的 profile 字段名和值（来自我们对 `boot.img` 的反汇编）：

| profile 字段 | 本机值 |
|---|---|
| `offset.init_task` | `0x219c800` |
| `offset.init_cred` | `0x21ada80` |
| `offset.root_task_group` | `0x23ed180` |
| `offset.selinux_enforcing` | `0x2d2b000`（普通 int，直接写 0） |
| `offset.slide_nfulnl_logger` | `0x2192668` |
| `offset.slide_boot_id` | `0x2c98c30` |
| `offset.slide_loggers_0_1` | `0x2192588` |
| `task_struct.prio` | `0xa8` |
| `task_struct.normal_prio` | `0xb0` |
| `task_struct.pi_lock` | `0x8d4` |
| `task_struct.pi_waiters` | `0x8e0` |
| `task_struct.pi_top_task` | `0x8f0` |
| `task_struct.pi_blocked_on` | `0x8f8` |
| `task_struct.cred` | `0x818` |
| `task_struct.real_cred` | `0x810` |
| `task_struct.seccomp` | `0x8b8` |
| `task_struct.pid` / `tgid` | `0x668` / `0x66c` |
| `task_struct.comm` | `0x820` |
| `task_struct.tasks` | `0x568` |
| `task_struct.atomic_flags` | `0x630`（待确认） |
| `cred.copy_size` | `0xa8` |
| `cred.caps_offset` / `caps_count` | `0x30` / `5` |
| `cred.usage_offset` | `0x00` |

缺的只有：`route.select_stack.waiter_shift`、`kernel_phys_load`/`kernel_phys_offset`、
以及 4.14 下 `select_stack` 是否真能复用它的 payload 布局。

---

## 7. 结论

1. **LSPrivilege 是目前 GhostLock 生态里最成熟的一支**：App 化、profile 化、W1/W2/W3 分阶段、
   handoff 到 KernelSU 加载模块，比自己改 PoC 舒服得多。
2. **但它现在不覆盖 4.14**：minSdk 31、无 4.x 模板、`kernel_major` 只允许 5/6、
   提取器推导 select_stack 依赖 BTF（你恰好没有）。
3. 对你这台车机，**最短路径仍是 Magisk**（BL 已解锁）；想走“临时 root”路线，
   要么等/推动 LSPrivilege 支持 4.14，要么继续用 4.14 独立 PoC（aresin 那套）自己 port。
4. 如果你愿意，我可以基于上面这张字段表，先产出一份 **4.14 候选 profile（HOCON）**，
   再用 native-only 方式在设备上试 `--route select_stack`，把 `waiter_shift` 暴力枚举出来。
   这是唯一能在不改 LSPrivilege 代码的前提下验证可行性的路线。

## 8. 安全提示

- 只从 GitHub Releases 下 APK，别用网盘/短链（项目自己在 README 里写“收费的都是诈骗”）；
- 这是公开 exploit：触发 UAF，失败通常直接 kernel panic 重启；
- 临时 root 重启即失效，成功后再次运行前要先重启；
- 车机上跑会改 `selinux_enforcing`，影响 OTA/保修/整车安全边界，建议只在研究场景用。
