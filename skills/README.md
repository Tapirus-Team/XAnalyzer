# XAnalyzer skills

8 个工作流 skill，对应 `xa` CLI 与 `xa-mcp` 的 17 个工具。它们只描述**怎么用**与**什么算完成**，不复制工具实现。

| Skill | 何时使用 | 主要命令 |
|---|---|---|
| `xanalyzer-triage` | 新样本、判断格式/架构/是否加壳 | `xa init/triage/route/strings` |
| `xanalyzer-unpack-vmp` | triage 路由为 VMP | `xa unpack --tool vmp` → `xa fd` |
| `xanalyzer-unpack-themida` | triage 路由为 Themida/WinLicense | `xa unpack --tool themida` → `xa fd` |
| `xanalyzer-devirt-tvm` | 样本含 `.tvm0` | `xa devirt scan/run/verify` |
| `xanalyzer-native-decompile` | 已脱壳 x86-64 PE/ELF | `xa fd open/info/decompile/xrefs` |
| `xanalyzer-emulation` | 需要观察函数行为或做 oracle 对比 | `xa emu run/diff` |
| `xanalyzer-apk` | APK/DEX 目标 | `xa apk recon/extract/decompile/findrefs` |
| `xanalyzer-yara` | 需要固化并校验打击特征 | `xa yara suggest/compile/scan/validate` |

## 安装

```powershell
powershell -ExecutionPolicy Bypass -File scripts/install_skills.ps1 -Check   # 列出现状
powershell -ExecutionPolicy Bypass -File scripts/install_skills.ps1          # 安装到 ~/.omp/agent/skills
powershell -ExecutionPolicy Bypass -File scripts/install_skills.ps1 -Force   # 覆盖已存在目录
```

只复制 `xanalyzer-*` 目录，不动其它 skill。目标默认 `$HOME\.omp\agent\skills`。

## 与本机其它 skill 的边界

- x86/ARM64 原生反编译、内核驱动、DMA 研究：交给 `ida-cheat-analyze` / `ghidra-cheat-analyze` / `binary-ninja-cheat-analyze`。
- VMP 完整 VM 还原（虚拟化函数级）：交给 `vmp-restore`。
- Android 样本的通用分析（不止 DEX）：先走本 `xanalyzer-apk`，native `.so` 再交接。

## 读报告 §0 的口径

`reports/report.md` §0 的 `application surface` 是 `artifacts/strings.json`（证据 E-026）的分桶读数，不是运行验证结论：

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

每桶最多列 4 条，`(+N more)` 的其余在 `artifacts/strings.json`。写结论时逐条引用命中的字符串或 API 名，并标明这是静态字符串证据（likely），不是运行验证；没有 `verification.result=pass` 支持的行为不要写成已验证。

## 共同前提

1. `uv run xa doctor --json` 的 `ok=true`，且目标能力的 `features.*=true`；
2. 所有分析都在 workspace 的样本副本上做，原始样本只读；
3. 缺工具/缺样本/门禁未授权 → 写 `NOT_RUN`，不得写成 PASS；
4. 只有 `status=ok` 且 `verification.result=pass` 的 stage 才能写“已验证”。
