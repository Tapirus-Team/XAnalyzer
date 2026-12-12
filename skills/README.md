# XAnalyzer skills

9 个工作流 skill，对应 `xa` CLI 与 `xa-mcp` 的 17 个工具。它们只描述**怎么用**与**什么算完成**，不复制工具实现。

| Skill | 何时使用 | 主要命令 |
|---|---|---|
| `xanalyzer-analyze` | **入口**：拿到样本要端到端出结论 | `xa pipeline` → 读 `stopped_at` → `xa report` |
| `xanalyzer-triage` | 新样本、判断格式/架构/是否加壳 | `xa init/triage/route/strings` |
| `xanalyzer-unpack-vmp` | triage 路由为 VMP | `xa unpack --tool vmp` → `xa fd` |
| `xanalyzer-unpack-themida` | triage 路由为 Themida/WinLicense | `xa unpack --tool themida` → `xa fd` |
| `xanalyzer-devirt-tvm` | 样本含 `.tvm0` | `xa devirt scan/run/verify` |
| `xanalyzer-native-decompile` | 已脱壳 PE/ELF：x86-64 走 fast-decomp，PE32 走 Ghidra | `xa fd open/info/decompile/xrefs` |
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

`reports/report.md` §0 有两块能力面：`imports by module`（来自 `artifacts/triage.json` 的 PE 导入表，证明镜像声明依赖哪些 API）和 `string surface`（来自 `artifacts/strings.json`，证据 E-026，补充协议字段、路径、端点与工具名单）。两块都是静态证据：导入表不证明函数被调用，字符串不证明字面量被使用。

权威读法与桶表写在 `skills/xanalyzer-triage/SKILL.md` 的「读 §0 的能力面（导入表为主，字符串补充）」：本 README 只复制 `xanalyzer-*` 目录到 `~/.omp/agent/skills`，不会安装到 agent 能读的位置，所以口径只在那个 SKILL.md 里维护一份；实际输出以 `xa report` 为准。

## 共同前提

1. `uv run xa doctor --json` 的 `ok=true`，且目标能力的 `features.*=true`；
2. 所有分析都在 workspace 的样本副本上做，原始样本只读；
3. 缺工具/缺样本/门禁未授权 → 写 `NOT_RUN`，不得写成 PASS；
4. 只有 `status=ok` 且 `verification.result=pass` 的 stage 才能写“已验证”。
