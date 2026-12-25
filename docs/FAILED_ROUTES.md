# 未打通路线与踩坑归档

> 本文档集中归档在 BYD DiLink 3.0（15 控制器，QCM6125 / `trinket`，Android 10，`4.14.117-perf`，2024-08-07 构建）研究过程中**未打通、不可行、已放弃的路线及适配期踩坑**。所有原始代码与过程记录均完整保留在本仓库中。最终已验证实践见 [`README.md`](../README.md)。

---

## 1. GhostLock（CVE-2026-43499）路线 — 未打通

- **目标机制**：futex PI 中 `remove_waiter()` 使用 `current` 而非 `waiter->task` 导致的 `rt_mutex_waiter` UAF。
- **已完成验证的部分**：
  - 源码、反汇编与真机行为三重确认设备内核受影响。
  - 按源码推导出触发时序（第一次 `CMP_REQUEUE_PI` 返回 `-EDEADLK` → owner 释放 target → 第二次 `CMP_REQUEUE_PI` 成功保留悬垂 `pi_blocked_on`）。
  - 发现并验证 `rt_sigreturn` FPSIMD 拷贝（`uc+0x2e0`）栈占位原语，QEMU 实测字段逐项核对命中 stale waiter。
- **失败 / 阻塞点**：
  1. **`pselect` 栈占位原语不可行**：本构建上 `waiter` 位于 `S0-0x190`，`sys_pselect6` 的 `stack_fds` 可控区最高到 `S0-0x198`，差 8 字节够不到（见 [`STAMPING_ANALYSIS.md`](STAMPING_ANALYSIS.md)）。
  2. **`sched_setattr` 在 4.14 无 PI 语义**：需改为 `sched_setscheduler`（`pi=true`）才能触发 `rt_mutex_adjust_pi`。
  3. **核心卡点 —— `fake_lock` 页回收失败**：真机 15+ 次与 QEMU 多组参数均未能稳定把伪造的 `fake_lock` 页落在已知内核地址上，现有的 KernelSnitch 泄漏原语与 `mm_struct` 页回收方式无法稳定完成，最终在 `rt_mutex_adjust_prio_chain+0x2e8`（`rt_mutex_top_waiter()` 返回 NULL）处 panic。
- **保留的历史研究文件**：
  - 完整过程与 QEMU 手册：[`PROGRESS.md`](PROGRESS.md)（§1–§26）
  - 过程状态记录：[`STATUS.md`](STATUS.md)
  - 静态反汇编审计：[`STATIC_AUDIT.md`](STATIC_AUDIT.md)
  - 栈占位几何分析：[`STAMPING_ANALYSIS.md`](STAMPING_ANALYSIS.md)
  - 移植与 P2b 说明：[`README_PORT.md`](README_PORT.md)、[`README_P2B.md`](README_P2B.md)
  - 源码与工具：`exploit/`、`probe/`、`qemu/`、`autotest/`

---

## 2. LSPrivilege 路线 — 当前不可用

- **机制**：[LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege) 是 GhostLock（CVE-2026-43499）的工程化 App 封装。
- **不可用原因**：
  - 底层仍依赖 CVE-2026-43499（受上述同一阻塞点限制）。
  - 要求按精确 `uname -r` 匹配 HOCON profile，在目标 `4.14.117-perf`（2024-08-07 构建）上无可用适配。
- **保留的分析文件**：[`lsprivilege-analysis.md`](lsprivilege-analysis.md)

---

## 3. KGSL CVE-2023-33107 适配期失败配置与踩坑

> 以下问题在 13 控制器参考研究与 15 控制器移植中已确认原因并规避；最终成功参数见 [`README.md`](../README.md) 与 [`KGSL_CVE-2023-33107.md`](KGSL_CVE-2023-33107.md)。

| 错误配置 / 误判 | 现象与原因 | 最终正确做法 |
|---|---|---|
| 768MB 后置临时压力或 `KGSL_PRESSURE_MB=0` 且无预压力 | `comm_hits=0`；本机 `task_struct` 为 order-3 slab（3840B，8 个/32KB），无法落入 order-0 UAF 页，仅回收页表页 | 使用 `KGSL_PREPRESS_MB=2048 KGSL_PRESSURE_MB=0`，在释放 UAF 对象**前**持有 2GB `MADV_DONTFORK` 预压力 |
| 沿用上游 Pixel 4GB KASLR slide 上限 | `slot_fail=0 kill_fail=0 kaslr_fail=184`，`task=0`；trinket 实测 slide 远超 4GB（15 控制器实测 `0x240000000`，13 控制器实测可达 `0x1009c00000`、`0x1523000000`） | 将 slide 上限放宽至 512GB（`0x8000000000`），保留 2MB 对齐、高 16 位 `0xffff` 与 `value >= link` 校验 |
| 用 `task_struct+0x400`（`sched_task_group`）解 KASLR | 动态任务该字段不指向 `root_task_group`（15 控制器实测 `group_exact_fair=0`） | 改用任务页 `0xb8` 处的 `fair_sched_class` 指针推导 slide，`0x400` 仅作诊断 |
| `KGSL_SELINUX_MODE=fs` 模式 | 虽拿到 `ROOT_STAGE uid_result=0`，但 `u:r:kernel:s0` 在 enforcing 下写 `/sys/fs/selinux/enforce` 返回 `EACCES`，exec `/system/bin/sh` 退出码 127 | 改用 `KGSL_SELINUX_MODE=page`，通过回收的页表页构造 PTE alias 直接将 `selinux_enforcing` 写 `0` |
| 跨构建复用二进制或假设符号偏移统一平移 | 13 控制器 → 15 控制器符号差值不统一（多数 `+0x200000`，但 `selinux_enforcing` / `root_task_group` 为 `+0x1fd000`，`udp_prot` 为 `+0x1fd600`） | 每个独立内核构建都必须从自身 `System.map` 逐项替换全部 9 个符号常量（`KERNEL_PHYS_TEXT=0x40080000`） |
| 初始假设 `KERNEL_PHYS_TEXT = 0x80080000` | `banner_match=0`；13 与 15 控制器实测物理基址均为 `0x40080000` | 保留 `linux_banner` 动态扫描，并将默认 `KERNEL_PHYS_TEXT` 设为 `0x40080000` |
| 未重启直接重跑 | 报 `prepare root resources failed: Address already in use`（旧 `kgsl_rootd` 占用抽象 socket）或高负载下 `pt_candidates=0` | 重跑前先重启车机恢复干净状态 |
