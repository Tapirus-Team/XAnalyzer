---
name: xanalyzer-triage
description: 用 XAnalyzer 建立工作区并完成样本侦察与路由（PE/ELF/APK）。当拿到新样本、需要判断格式/架构、确认是否加壳、决定下一步脱壳还是直接反编译时使用。触发词：XAnalyzer triage、新样本侦察、判断加壳、xa init、路由选择。
---

# XAnalyzer 侦察与路由

## 概述

`triage` 是整条工具流的入口：把样本复制进 workspace，静态解析格式/架构/节表/入口/导入，用保守 YARA 规则匹配已知保护壳，然后由 `route` 给出下一步。

能力边界：

- 只做静态解析，不执行样本。
- 保护识别是**候选 + 证据**，不是断言；字符串命中只算 `medium`。
- 未知保护不猜测，`route` 返回 `needs_human` 时必须交接人工。

## 前置

```powershell
uv run xa doctor --json          # ok=true 才继续；features.* 决定后续可用能力
```

没有 workspace 时先 `init`，不要直接分析原始样本。

## 工作流

```powershell
uv run xa init <sample> --json                       # -> {"ws": "...", "sha256": ...}
uv run xa triage --ws <ws> --json                    # artifacts/triage.json
uv run xa route --ws <ws> --json                      # next[] + note
uv run xa strings --ws <ws> --min-len 6 --json        # artifacts/strings.json
```

MCP 等价：`xa_init` → `xa_triage` → `xa_route` → `xa_strings`。

读 `artifacts/triage.json` 的 `format` / `arch` / `bits` / `sections` / `entry` / `entry_in_exec` / `imports.count` / `entropy` / `candidates[]` / `recommended_route` / `route_note`。

## 读 application surface（字符串证据）

`xa report` 会在 `reports/report.md` §0 把 `artifacts/strings.json`（证据 E-026）渲染成 `application surface` 分桶。每桶最多列 4 条，`(+N more)` 的其余在 JSON 里。

| 桶 | 命中形态 | 说明 |
|---|---|---|
| http client | `https://`、`Content-Type`、`User-Agent`、`WinHttp*` | 网络客户端与协议 |
| process memory | `OpenProcess`、`ReadProcessMemory`、`VirtualAllocEx`、`Nt*VirtualMemory`、`CreateToolhelp32Snapshot` | 跨进程读写/枚举 |
| input hooks and windows | `SetWindowsHookEx*`、`GetAsyncKeyState`、`EnumWindows` | 全局输入与窗口枚举 |
| certificates and hashing | `Crypt*`、`Cert*`、`PFXImportCertStore` | 证书/哈希 |
| registry writes | `Reg*Value*`、`RegCreateKeyEx*` | 注册表读写 |
| child processes | `ShellExecute*`、`CreateProcess*`、`WinExec` | 拉起外部程序 |
| endpoints | `^/[A-Za-z]…` 且含小写元音段 | 服务端路径，如 `/version`、`/WoHaha` |
| registry paths | `HKEY…`、`Software\…` | 配置位置 |
| analysis tool names | `x64dbg.exe`、`ida.exe`、`wireshark.exe` 等 | 反调试/反抓包名单 |
| executables | `*.exe` | 目标/伴随程序 |
| game / addon paths | `\Interface\AddOns`、`\WTF\Account` 等 | 目标目录布局 |
| config and data files | `*.json`、`*.dat`、`*.lua`、`*.zip` | 配置与资源 |
| keys and sessions | `CardKey`、`expiretime`、`sessions` | 授权/会话字段 |
| other api-like names | 未被上述桶认领的 API 形名字（`^[A-Z][A-Za-z0-9]{9,}$` 且含驼峰与小写段） | 兜底桶：不在白名单的 API 也不会被丢掉 |

- 兜底桶保证“不在具名桶里的 API 名”仍然出现在报告里（`(+N more)` 给出总数）；完整名单在 `artifacts/strings.json`。非 API 文本（UI 文案、错误消息）不单独分桶，也只在 JSON 里。

- 桶名是字符串的分类读数，不是运行验证；以 `xa report` 的实际输出为准（实现见 `src/xanalyzer/report.py` 的 `SURFACE_BUCKETS`，本表可能滞后）。
- 回答“这程序是干什么的”时逐条引用命中的字符串或 API 名（`OpenProcess`、`WinHttpSendRequest`、`\Interface\AddOns`）。这些 API 名来自样本字符串，不是导入表证据；字符串只证明字面量存在，不证明它被调用，没有运行证据的行为写 `likely` 或 NOT_RUN。
- 全量：`uv run xa strings --ws <ws> --min-len 4 --limit 100000 --json`。

## 门禁

- `triage` stage 的 `verification.result == "pass"`（`triage.parse`）才算侦察完成。
- 每个候选必须有 `evidence[]`；只有 YARA 命中的候选是 `medium`，不能据此下结论。
- `recommended_route` 为 `needs_human` / `native-other`（x86、ARM64）时写 NOT_RUN 并交接：
  - x86/ARM64 原生反编译 → `ida-cheat-analyze` / `ghidra-cheat-analyze` / `binary-ninja-cheat-analyze`；
  - 完整 VMP VM 还原 → `vmp-restore`。
- `recommended_route=unsupported` 且候选是 `generic-packer`（`.text` raw_size=0 且入口不在 `.text`）表示“已加壳但节名不带保护器签名”：不要判死，按 `route_note` 显式试 `xa unpack --tool vmp`，再用 `--tool themida`，保留 `unpack.dump` 通过的那个；试完仍失败才写 NOT_RUN。
- 已知壳（VMP/Themida）走对应 unpack skill；`.tvm0` 走 devirt skill；APK 走 apk skill。

## 常见坑

- 工具自身的字面量会命中保护规则（例如 `xa-emu.exe` 内含 "Themida"），因此字符串证据只算 `medium`；强证据只有保护器节名（`.vmp0`/`.vmp1`/`.themida`/`.tvm0`）与「`.text` raw_size=0 且入口不在 `.text`」的结构判据（后者只说明“已加壳”，不指家族，见 `generic-packer`）。
- workspace 名是 `<stem>-<sha256[:8]>`；样本路径会 ASCII 化，原始名记在 `manifest.sample.original_name`。
- `xa init` 对同一 SHA 复用已有 workspace；要并行多份用 `--force`（追加 `-b`/`-c`），不删旧目录。

## 交付物

- `workspaces/<...>/manifest.json`（stage、argv、artifact hash、next）
- `artifacts/triage.json`、`artifacts/strings.json`
- 侦察结论：格式、架构、候选与证据、推荐路由
