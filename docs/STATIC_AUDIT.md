# 静态审计报告：设备内核是否偏离 4.14.117 的 RT-mutex/futex 路径

日期：2026-12-11
对象：`Image_20240807`（设备 boot.img 解出的同一内核）+ `symbols.txt` + `vmlinux_20240807.elf`
方法：对 chain 上每个函数反汇编，逐条对照 4.14.117 源码（`/tmp/rtmutex414.c`、`/tmp/futex414.c`）
结论：**未发现 vendor 偏离；关键路径与 4.14.117 源码一致，漏洞模式完整存在。**

---

## 1. `task_blocks_on_rt_mutex` @ `0xffffff80081376a8`

| 源码语义 | 反汇编证据 |
|---|---|
| `if (owner == task) return -EDEADLK;` | `ldr x8,[x0,#0x18]; and x23,x8,#~1; cmp x23,x2; b.eq +0xac` → `mov w20,#-35` |
| `waiter->task = task; waiter->lock = lock;` | `stp x20,x19,[x21,#0x30]`（task 0x30 / lock 0x38） |
| `waiter->prio = task->prio` | `ldr w9,[x20,#0xa8]; str w9,[x21,#0x40]` |
| `rt_mutex_enqueue(lock, waiter)` | 内联 rb 插入 + `bl rb_insert_color_cached` @ `+0x130` |
| **`task->pi_blocked_on = waiter`（在 chain walk 之前）** | `str x21,[x20,#0x8f8]` @ `0x81377e0`，之后才 `bl rt_mutex_adjust_prio_chain` |

✅ 与源码顺序一致：`pi_blocked_on` 在 chain walk 之前就被设置。

## 2. `__rt_mutex_start_proxy_lock` @ `0xffffff8008137440`

| 源码语义 | 反汇编证据 |
|---|---|
| `try_to_take_rt_mutex(lock, task, NULL)` | `mov x1,x2; mov x2,xzr; bl try_to_take_rt_mutex` |
| 成功返回 1 | `cbz w0` → `mov w0,#1; b ret` |
| 否则 `task_blocks_on_rt_mutex(lock, waiter, task, FULL)` | `mov w3,#1; bl task_blocks_on_rt_mutex` |
| `if (ret && !owner) ret = 0` | `ldr x8,[x19,#0x18]; cmp x8,#2; csel w0,wzr,w0,lo` |

✅ 与源码一致（`remove_waiter` 不在这个函数里，而在下面的 wrapper）。

## 3. `rt_mutex_start_proxy_lock` @ `0xffffff80081379d0`

| 源码语义 | 反汇编证据 |
|---|---|
| `__rt_mutex_start_proxy_lock` 后 `if (ret) remove_waiter(lock, waiter)` | `try_to_take` 成功 → `mov w21,#1` → `bl remove_waiter`；`task_blocks` 返回非 0 → `bl remove_waiter` |

✅ 与源码一致：**ret != 0（包括成功 ret==1）都会走 `remove_waiter`**，
而 `remove_waiter` 用的是 `current`（= requeue 线程），不是 `waiter->task`。

## 4. `remove_waiter` @ `0xffffff8008137a60` — 漏洞核心

```
0x8137a74: ldr x22,[x0,#0x10]      ; lock->waiters.rb_leftmost
0x8137a78: ldr x8,[x22,#0x38]      ; top_waiter->lock
0x8137a7c: cmp x8,x0
0x8137a80: b.ne 0x8137c78          ; → brk #0x800（BUG）
0x8137a84: mrs x20, SP_EL0         ; current
0x8137a8c: add x21,x20,#0x8d4      ; &current->pi_lock
0x8137aa0: ldr x8,[x23]            ; waiter->tree_entry.__rb_parent_color
0x8137aa4: cmp x8,x23              ; RB_EMPTY_NODE?
0x8137aa8: b.eq skip
0x8137ab4: bl rb_erase_cached      ; rt_mutex_dequeue
0x8137ac0: str xzr,[x20,#0x8f8]    ; current->pi_blocked_on = NULL
```

✅ 确认：清的是 **`current`（requeue 线程）** 的 `pi_blocked_on`，
`waiter->task`（真正的等待者）不受影响 —— 这就是 CVE 的根因。

⚠️ 额外发现：`rt_mutex_top_waiter()` 对空树没有 NULL 检查：
`rb_leftmost == NULL` 时 `ldr x8,[x22,#0x38]` 会访问 `0x38` → **NULL 解引用 panic**。
这正是“W 已被 rollback 摘掉、cleanup 再调 remove_waiter”时崩溃的原因。

## 5. `rt_mutex_cleanup_proxy_lock` @ `0xffffff8008137d38`

| 源码语义 | 反汇编证据 |
|---|---|
| `try_to_take_rt_mutex(lock, current, waiter)` | `mrs x21,SP_EL0; bl try_to_take_rt_mutex` |
| `if (owner != current) remove_waiter` | `ldr x8,[x19,#0x18]; and x8,#~1; cmp x8,x21; b.eq skip; bl remove_waiter` |

✅ 与源码一致：`owner == current` 时**跳过** `remove_waiter`（我们的“成功路径”依赖这一点）。

## 6. `futex_requeue` @ `0xffffff8008175260`

```
0x8175eb0: ldr x1,[x26,#0x40]      ; waiter = this->rt_waiter
0x8175eb4: add x0,x27,#0x10        ; lock   = &pi_state->pi_mutex
0x8175eb8: ldr x2,[x26,#0x10]      ; task   = this->task   ← 关键
0x8175ebc: str x27,[x26,#0x38]     ; this->pi_state = pi_state
0x8175ec0: bl rt_mutex_start_proxy_lock
```

✅ 第二个参数确实来自 futex_q 的 `task` 字段（偏移 0x10），不是 `current`。
与源码 `rt_mutex_start_proxy_lock(&pi_state->pi_mutex, this->rt_waiter, this->task)` 一致。

## 7. `rt_mutex_adjust_prio_chain` @ `0xffffff8008136a58`

- 区间内存在 6 处 `brk #0x800`（`0x8137260`–`0x8137274`）和 2 处 `0x81373d8/0x81373ec`
- 对应 `rt_mutex_top_waiter()` 的 `BUG_ON(w->lock != lock)` 内联
- 多次 `ldr x,[x,#0x10]` 读取 `rb_leftmost`，随后 `ldr [.,#0x38]` 比较 `lock`

✅ 与源码一致，且确认 `top_waiter` 在 dequeue 之前被调用，空树会触发 BUG。

## 8. `__sched_setscheduler` @ `0xffffff80080f5298`

- `rt_mutex_adjust_pi` 调用点 `0x80f5b30`，由 `tbz w27,#0` 保护（`pi` 参数）
- `sched_setscheduler` 系统调用路径传 `pi=true`（源码 `__sched_setscheduler(p, attr, true, true)`）
- `sched_setattr` 路径传 `pi=false`（源码 `..., false)`）

✅ 与源码一致；我们改用 `sched_setscheduler` 是正确的。

## 9. vendor backport 检查

- `kernel/locking/rtmutex.c`：4.14.117 与 4.14.336 **几乎逐字节相同**（仅 `rt_mutex_proxy_unlock` 签名变化）
- `kernel/futex.c`：差异集中在 `owner exiting`（`wait_for_owner_exiting`）和 `fixup_pi_state_owner` 容错，
  不改变 requeue_pi 代理语义
- 设备符号表：`wait_for_owner_exiting` **不存在** → vendor 未合入 4.14.336 的 futex 后修

---

## 结论

1. chain 上 8 个关键函数与 4.14.117 源码逐条对应，**没有 vendor 分支或语义改动**。
2. 漏洞模式（`remove_waiter` 用 `current`、rollback 留下 dangling `pi_blocked_on`）**完整存在**。
3. panic 来自内核自身的 `BUG_ON`/NULL 解引用，而不是“魔改导致行为不同”。
4. `remove_waiter` 对空树的 NULL 解引用，解释了旧时序下“W 已摘掉、cleanup 再调用”时的崩溃。
