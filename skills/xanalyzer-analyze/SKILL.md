---
name: xanalyzer-analyze
description: 端到端分析样本的入口 skill：一条命令跑完 triage → 脱壳/反虚拟化 → 反编译 → 字符串 → YARA → 报告，再按 stopped_at 决定分支。当用户说「分析这个样本」「跑一遍 XAnalyzer」「这是什么程序」「给份报告」，或拿到 PE/ELF/APK 不知从哪开始时使用。触发词：分析样本、端到端分析、xa pipeline、生成报告。
---

# XAnalyzer 端到端分析

## 概述

这是本工具流的**入口**：不先判断阶段，直接让 pipeline 自己按 `next[]` 走；跑完后从 `stopped_at` 与 `reports/report.md` 得出结论。其余 8 个 skill 是单阶段手册，需要深挖时再加载。

能力边界：

- 默认不执行原始样本；唯一例外是显式 `--verify --allow-host-exec` 的 TVM 差分（运行的是打过补丁的镜像）。
- 保护识别与 API 能力都是静态证据：导入表证明**声明依赖**，字符串证明**字面量存在**，都不证明被调用。
- 缺工具/缺样本/门禁拒绝一律 `NOT_RUN`，不得写成 PASS。

## 前置

```powershell
uv run xa doctor --json          # ok=true 且 features.* 决定能跑哪些阶段
```

MCP 等价：`xa_doctor`。MCP 已配置时不需要 skill 也能跑，本 skill 只固定**顺序与判读**。

## 工作流

```powershell
uv run xa pipeline <sample> --profile auto --json
# 带误报门禁（建议总是带）：
uv run xa pipeline <sample> --profile auto --baseline 3rdparty\fast-decomp\crates\fd-discover\tests\fixtures\thunks.exe --json
```

MCP：`xa_pipeline(sample, profile="auto", baseline=[...], verify=False, allow_host_exec=False)`。

返回 `{ok, ws, profile, stages_run, stopped_at, note, next, report, exit_code}`，按 `stopped_at` 分支：

| stopped_at | 含义 | 下一步 |
|---|---|---|
| `null` | 全链跑完，`report.evidence` 通过 | 读 `reports/report.md` |
| `needs_human` | 多个高置信度保护候选 | 用 `xa unpack --ws <ws> --tool vmp`（或 `themida`）**显式选一次**；成功后 dump 变 active 并自带 `triage:dump`，再跑 `xa pipeline` / `xa report` 继续。不要用 `--profile`：路由是 `needs_human` 时它只会返回 `wrong_profile` |
| `wrong_profile` | 指定 profile 与 triage 路由不符 | 按 `note` 里的路由换 profile，或改 `auto` |
| `"<stage>"` 且 `ok=false` | 该阶段失败 | 看 `logs/<stage>-*.log`，按对应单阶段 skill 处理 |

profile 与路由的对应：`native-x64→native`、`vmp→vmp`、`themida→themida`、`tvm→tvm`、`apk→apk`。路由为 `unsupported` 且候选是 `generic-packer`（`.text` raw_size=0、入口不在 `.text`，VMProtect 3.x 常见）时，可显式 `--profile vmp` 试一次，失败再 `--profile themida`，保留 dump 通过 `unpack.dump` 的那个。

中途接手时用 `xa_status` / `xa_route` 看 `next[]`，不要凭记忆猜阶段。

## 报告怎么读

`reports/report.md` 按「先结论后流程」排：

1. §0 摘要：样本哈希、格式、保护候选、反编译顺序（OEP 优先）、`imports by module`（声明依赖；样本没有导入表时该块不出现）、`string surface`（补充：端点/路径/工具名单；无可用字符串时不出现）、YARA 计数。
2. §1–§7：保护诊断、脱壳、反虚拟化、反编译（≤8 个体）、模拟、APK、YARA。
3. §8 证据表 `E-xxx`：stage、artifact 路径、sha256、门禁结果；引用任何文件都写编号。
4. §9 限制、§10 工具流原理。

回答用户时的顺序固定为：**机制 → 证据 → 限制**。说“能做什么”时引用 `模块!函数` 或具体字符串；说“已经验证”时必须有 `verification.result=pass`。

## 门禁

- `pipeline` 的 `ok=true` 只代表没阶段失败；结论仍要看各 stage 的 `verification.result`。
- `NOT_RUN` 表示门禁拒绝或未尝试（缺工具、缺样本、未授权），不得转写成 PASS。
- 报告里没有对应 `verification.result=pass` 的行为，只能写 `likely` 或 NOT_RUN。
- `xa report --ws <ws>` 每次都**无条件重建**并重算全部证据哈希（失败则 `problems` 非空、退出码 1）；只有 pipeline 会在报告落后于最新 stage 时自动补建（`pipeline._finish` 里的 stale 判断）。

## 常见坑

- `needs_human` 只由 **high** 置信度候选触发（节名 `.vmp0`/`.themida`/`.tvm0`）；字符串里出现 "Themida" 只算 `medium`，样本仍会按 vmp/native 路由往下走。
- 模拟执行只走 `xa emu`（x86rc-emu 引擎，仅 x86-64/PE32+）：PE 内函数用 `--mode pe --start <va>`，裸字节/ devirt 产物用 `--mode code --base`。PE32/ARM64 会返回 `emu.arch`，记 `NOT_RUN` 并交接 ida/ghidra/binja；外部模拟器（unicorn/qiling）的结果只能标为带外证据，不能写成 `xa-emu` 结果。`unthemidator` 内部用 Unicorn，那是脱壳不是模拟。
- 失败阶段的 stderr 在 stage 记录的 `error.stderr_tail`，日志路径在 `artifacts[]`（`logs/<stage>-<stamp>.log`）；从 `xa status` 或 `manifest.json` 取，不要按固定文件名猜。
- 在已完成 workspace 上重跑：只重跑 `triage` 并按需重建报告，**不会重做脱壳**；要重跑整链用新样本路径或 `xa init --force` 另开目录。
- 忘了 `--baseline`：报告会写 `no baseline configured`，YARA 误报门禁等于没跑。
- `--profile vmp|themida` 只在 triage 路由就是该家族，或路由为 `unsupported` + `generic-packer` 时生效；对 `needs_human`、`native-x64` 只会得到 `wrong_profile`（路由语义，不是失败）。选保护器要用 `xa unpack --tool`，不是 `--profile`。
- 同一 workspace 多次重跑会让 `stages[]` 累积（append-only），`xa status` 只取最新一条。

## 交付物

- `workspaces/<stem>-<sha8>/reports/report.md`（§0 摘要 + §8 证据表）
- `manifest.json`（stage、argv、artifact hash、next）
- `artifacts/`（triage/strings/decompile/unpack/yara 的原始产物）
- 给用户的结论：机制、引用到的 `E-xxx` 与具体函数/字符串、NOT_RUN 清单
