# BYD DiLink 3.0（15 控制器）Root 研究

对 BYD DiLink 3.0 车机（15 控制器）进行 root 可行性的公开研究记录。
目标设备为 QCM6125（Snapdragon 665 / trinket）、Android 10、内核
`4.14.117-perf`（2024-08-07 构建），Bootloader 已解锁（verity orange、
data 未加密）。

研究围绕 **GhostLock（CVE-2026-43499）** —— futex PI 的
`remove_waiter()` 使用 `current` 而不是 `waiter->task` 导致的
`rt_mutex_waiter` UAF —— 展开，目标是先泄漏 KASLR slide，再落 cred patch。

---

## 当前状态（重要）

| 项 | 状态 |
|---|---|
| 目标内核是否存在漏洞 | ✅ 源码 + 反汇编 + 真机行为三重确认 |
| UAF 触发时序 | ✅ 真机 + QEMU 双验证 |
| `rt_sigreturn` stamp 命中 waiter | ✅ QEMU 实测字段逐项核对 |
| fake_lock 页回收（已知地址 + 可控内容） | ❌ 未成功 |
| 完整 root | ❌ **未达成** |

**本仓库记录的是研究过程与已确认的结论，不是可用的 root 工具。**
最终卡点是：需要让伪造的 `fake_lock` 页落在已知内核地址上，
现有的 KernelSnitch 泄漏原语和 mm_struct 页回收方式在目标设备上无法稳定做到。

---

## 关键结论摘要

1. **内核确实是受影响版本**：`remove_waiter()` 反汇编确认使用
   `current`（`SP_EL0`），清的是调用者而非 waiter task 的 `pi_blocked_on`。
2. **触发时序（源码推导，非照搬）**：
   - 第一次 `FUTEX_CMP_REQUEUE_PI` 返回 `-EDEADLK`（回滚，W 出树，
     waiter task 的 `pi_blocked_on` 保留）
   - owner 释放 target（用带超时的 `LOCK_PI` 实现）
   - 第二次 `CMP_REQUEUE_PI` 成功，`requeue_pi_wake_futex` 让 waiter
     走 `!q.rt_waiter` 成功路径返回，不经过 `remove_waiter` → 悬垂指针保留
3. **栈占位原语**：`sys_rt_sigreturn` 的 FPSIMD 拷贝
   （`S0-0x290` 起 0x200 字节）覆盖 stale waiter（`S0-0x1c0` 附近），
   handler 里写 `uc+0x2e0` 即可伪造 `rt_mutex_waiter`。
4. **panic 的真实原因**：chain 走到 `rt_mutex_adjust_prio_chain+0x2e8`
   （`ldr x8,[x27,#0x38]`，`x27=NULL`）——`rt_mutex_top_waiter()`
   在空树时返回 NULL；说明 chain 读到的 `fake_lock` 页没有我们的 payload。
5. **vendor 未偏离**：设备内核 chain 上 8 个关键函数与 4.14.117 源码
   逐条对应（见 `docs/STATIC_AUDIT.md`）。

---

## 仓库结构

```
docs/
  PROGRESS.md            完整研究记录（含 QEMU 环境搭建手册 §24）
  STATIC_AUDIT.md        设备内核 8 个关键函数的逐条反汇编审计
  STAMPING_ANALYSIS.md   栈占位原语的几何推导
  README_PORT.md         镜像/target.h 分析
  README_P2B.md          leak-only harness 说明
  STATUS.md              过程状态记录
  lsprivilege-analysis.md LSPrivilege 调研
exploit/
  src/                   移植后的 exploit 源码（基于 OPPO PCKM00 移植，Apache-2.0）
  targets/trinket-qcm6125/target.h   设备专用偏移
  Makefile / Makefile.p2b
probe/
  sigframe_probe.c       零风险 sigframe 布局自检
  bootid_watch.c         监视 boot_id 是否被内核写入
qemu/
  init.c                 initramfs init（挂载、/dev/ashmem、kmsg 重定向）
  virt_ramoops.dtb       带 ramoops 节点的 QEMU virt DTB
autotest/
  autotest.sh            真机参数扫描脚本（DEVICE 环境变量传设备地址）
```

---

## 复现 QEMU 环境

完整步骤见 `docs/PROGRESS.md` §24.4。要点：

- 需要对原 `Image` 打一个补丁：`is_scm_armv8`（文件偏移 `0x5483f0`）
  改成 `mov w0,#0; ret`，否则 Qualcomm SCM 的 `smc #0` 在 QEMU 下
  触发 undefined instruction。
- 内核无 PL011/8250/virtio，QEMU 下没有串口输出；
  用 DTB 里的 ramoops 节点 + QEMU monitor `pmemsave` 读内核日志。
- 调试用 lldb 连接 gdbstub，配合 `nokaslr` 解析符号。

---

## 免责声明

本项目仅用于作者自有设备的兼容性/安全研究，目的是理解车机系统的
提权面并推动修复。请勿用于未授权设备。研究过程可能导致内核 panic、
设备重启，风险自负。

---

## 致谢与许可

- 漏洞与原始 PoC：[NebuSec CyberMeowfia — IonStack Part III](https://nebusec.ai/research/ionstack-part-3/)
- 4.14 移植参考：[yijiacloud/GhostLock-OPPO-PCKM00](https://github.com/yijiacloud/GhostLock-OPPO-PCKM00)（Apache-2.0）
- 其他参考：[NothingFumo/ghostlock-aresin](https://github.com/NothingFumo/ghostlock-aresin)、
  [cyberbalsa/GhostLock-NVIDIA-Shield-9.2.4](https://github.com/cyberbalsa/GhostLock-NVIDIA-Shield-9.2.4)

`exploit/` 目录基于 OPPO PCKM00 的移植修改而来，遵循 Apache-2.0，
许可证见 `exploit/LICENSE-OPPO-APACHE2`；本仓库其余内容同样以
Apache-2.0 发布，见 `LICENSE`。
