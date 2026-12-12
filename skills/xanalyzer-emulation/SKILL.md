---
name: xanalyzer-emulation
description: 用 xa-emu（x86rc-emu 引擎）对 PE 入口或裸 x86-64 代码做受控模拟执行，读取寄存器/停止原因/trace，并用 diff 做 oracle 对比。当需要观察函数行为、验证还原结果或区分“模拟成功”和“真机运行”时使用。触发词：模拟执行、xa emu、emulation、trace、寄存器对比、oracle。
---

# 受控模拟执行（xa-emu）

## 概述

`xa emu` 在 x86rc-emu 上执行两类目标：

- `--mode pe`：映射活动 PE、按入口执行，导入调用落到 vmp-unpack catalog 的**合成 stub**；
- `--mode code`：把裸 x86-64 字节加载到 `--base` 地址，带栈与 sentinel 返回地址。

**模拟只走 `xa emu`。** 不要用 Python `unicorn` / `qiling` / 自写解释器代替：

- `xa-emu` 是 `tools/xa-emu` crate 的产物（依赖 `3rdparty/x86rc-emu`），`xa doctor` 解析到 `bin/xa-emu.exe`；
- 要模拟任意地址的函数，用 `--mode code` + `--base` + `--reg`（必要时 `--stack`、`--max-steps`），不要把二进制喂给别的模拟器；
- `3rdparty/unthemidator` 内部确实用 Unicorn，但那是**脱壳工具**，不是分析用的模拟执行；看到它不代表可以用 Unicorn 手搓。

能力边界：

- 只支持整数指令；SSE/x87/AVX 触发 unsupported hook。
- 不是系统模拟器：没有 WinAPI 语义、没有调度、没有真实内存管理。
- 默认不执行原始样本进程；模拟器里跑的是同一份代码，但结果是“模拟”，必须与真机区分。

## 前置

```powershell
uv run xa doctor --json | jq .features.emu_pe
uv run xa emu run --ws <ws> --mode code --code <file> --base 0x1000 --json
```

## 工作流

```powershell
# 裸代码
uv run xa emu run --ws <ws> --mode code --code tests/fixtures/mov_rax_42.bin --base 0x1000 --json
uv run xa emu run --ws <ws> --mode code --code tests/fixtures/ud2.bin --base 0x1000 --json
uv run xa emu run --ws <ws> --mode code --code stub.bin --base 0x1000 `
  --reg rcx=0x10 --reg rdx=0x20 --max-steps 10000 --dump --json

# PE 入口
uv run xa emu run --ws <ws> --mode pe --max-steps 200000 --json

# oracle 对比（同输入跑两次，比较寄存器/内存）
uv run xa emu diff --ws <ws> --mode code --code a.bin --base 0x1000 --diff-until 0x1008 --compare-stack --json
```

MCP 等价：`xa_emu(ws_path, action="run"|"diff", params={...})`。

读 `result.stop_reason`：`exit`（正常返回）、`invalid`（非法指令，退出码 3）、`limit`（步数/超时）、`unsupported`（未实现指令或 hook）。

## 门禁

- 只有 `stop_reason == "exit"` 才能讨论执行结果；`limit`/`unsupported`/`invalid` 一律写“未完成”，并给出原因。
- `diff` 需要两次运行都是 `exit` 才能判定一致；任一侧 `invalid`/`unsupported`/`syscall`/`interrupt`/`error` → `failed`，只有 `limit`/`timeout` 才记 `partial`。
- `xa emu run` 的 CLI 退出码：`exit` → 0，`invalid`/`unsupported` → 3，其它失败 → 1。
- 需要看寄存器时加 `--watch-regs r9,r10`：每条 trace 带执行前寄存器值（不带则保持旧形状）；定位 VM 解释器时按 `jmp <reg>` 的下一跳读取该寄存器，即字节码指针。
- 导入调用是合成 stub，任何“API 返回值”结论都要标注 synthetic。
- 模拟结果不能当作真机证明；需要真机时明确交接。
- 工具缺失（`emu_pe=false`）、参数非法或运行未授权时写 `NOT_RUN`，不要用“跑不起来”冒充失败结论。

## 常见坑

- `--mode code` 下 `--stack` 与 `--reg rsp=...` 互斥。
- `--compare-stack` 要求两次运行都 `--dump`，否则没有可比的内存。
- trace 默认开启，会产生 JSONL；长跑用 `--no-trace` 或限制 `--max-steps`。
- 反汇编/伪代码里的 SSE 指令大概率触发 unsupported，不代表代码有错。

## 交付物

- `artifacts/emu/<run-id>/{trace.jsonl,memory.bin,result.json}`
- manifest 中 `emu` stage（gate `emu.run` / `emu.diff`）
- 两次 diff 的差异列表
