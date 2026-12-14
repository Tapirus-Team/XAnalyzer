# XAnalyzer

逆向分析一体化工具流：侦察 → 壳/保护识别 → 模拟执行脱壳 → 反编译/反虚拟化 → 特征提取 → YARA 校验 → 报告。

输入 PE / ELF / APK。所有输出写进 workspace 的 `manifest.json`，作为唯一事实来源；报告只引用 manifest 里的 artifact 与 hash。

## 5 分钟安装

```powershell
cd D:\OpenSources\XAnalyzer
git submodule update --init --recursive        # rust_ASC 的 radguard（可选；缺了 APK 能力为 NOT_RUN）
powershell -ExecutionPolicy Bypass -File scripts/bootstrap.ps1
uv run xa doctor --json
```

`bootstrap.ps1` 建 `.venv`、装本包、构建缺失的 3rdparty 工具并复制到 `bin/`。`doctor.ok=true` 表示必需工具可用；`features.*` 告诉你哪些能力真的能跑。

| feature | 依赖 | 缺失时 |
|---|---|---|
| `native_decompile` | `bin/fast-decomp.exe` | 原生 stage 记 NOT_RUN |
| `emu_pe` | `bin/xa-emu.exe` + catalog | xa-emu 的 PE 模拟不可用（code 模式仍可用），PE32/回退走 unicorn |
| `emu_unicorn` | `unicorn` Python 绑定 | PE32、`--bits 32` 与 unsupported 回退记 NOT_RUN |
| `pe_unpack_vmp` | `bin/vmp-unpack.exe` + catalog | VMP stage 记 NOT_RUN |
| `pe_unpack_themida` | `bin/unthemidator.exe` + catalog | Themida stage 记 NOT_RUN |
| `tvm_devirt` | `.venvs/tvm`（Python 3.13） | TVM stage 记 NOT_RUN |
| `android` | `bin/rust_ASC.exe` | APK stage 记 NOT_RUN |
| `yara` | `yara-x` Python 绑定 | YARA stage 记 NOT_RUN |

## 常用命令

```powershell
uv run xa init <sample> --json                     # workspace
uv run xa triage --ws <ws> --json                   # 格式/架构/保护候选/路由
uv run xa route --ws <ws> --json                    # 下一步动作与原因
uv run xa pipeline <sample> --profile auto --json   # 一次跑完整条链
uv run xa report --ws <ws>                          # reports/report.md（含 E-xxx 证据表）
```

`--profile auto|native|vmp|themida|tvm|apk`。`pipeline` 返回 `stopped_at`：`wrong_profile` / `needs_human` 是正常停点（退出码 0），只有实际执行过的 required stage 失败才退出 1。

## 场景

| 场景 | 命令序列 |
|---|---|
| 原生 x86-64 PE/ELF | `xa init` → `xa triage` → `xa fd open` → `xa fd decompile --param function=0x...` → `xa strings` → `xa yara suggest/compile/validate` → `xa report` |
| VMP | `xa triage` → `xa unpack --tool vmp` → `xa status` → `xa fd ...` → `xa yara ...` → `xa report` |
| Themida/WinLicense | `xa triage` → `xa unpack --tool themida [--license-file]` → 读 `vms.json` → `xa fd ...` → `xa report` |
| TVM `.tvm0` | `xa devirt scan` → `xa devirt run --root 0x...` → 检查 `truncated`/`unresolved` → 可选 `xa devirt verify --allow-host-exec` |
| APK | `xa apk recon` → `xa apk extract` → `xa apk decompile --prefix ...` → 对提取的 `classes*.dex` 跑 `xa yara` |

细节：`docs/WORKFLOW.md`；每个 3rdparty 工具的坑：`docs/TOOLS.md`；分层与信任边界：`docs/ARCHITECTURE.md`。

## MCP 配置

```powershell
powershell -ExecutionPolicy Bypass -File scripts/install_mcp.ps1 -DryRun   # 先看合并结果
powershell -ExecutionPolicy Bypass -File scripts/install_mcp.ps1           # 写 ~/.omp/agent/mcp.json
```

写入的条目：

```json
{"type": "stdio",
 "command": "<repo>\\.venv\\Scripts\\python.exe",
 "args": ["-m", "xanalyzer.mcp_server"],
 "env": {"XA_HOME": "<repo>"},
 "timeout": 600000}
```

脚本会先备份 `mcp.json.bak-<timestamp>`，其它 server 原样保留。已存在独立的 `fast-decomp` / `rust_ASC` MCP 条目时不删除，但 XAnalyzer 已代理同样能力，重复挂载会得到重复工具。

17 个工具：`xa_doctor`、`xa_init`、`xa_status`、`xa_triage`、`xa_route`、`xa_strings`、`xa_unpack`、`xa_devirt`、`xa_emu`、`xa_fd`、`xa_apk`、`xa_yara_suggest`、`xa_yara_compile`、`xa_yara_scan`、`xa_yara_validate`、`xa_report`、`xa_pipeline`。

## Skills

```powershell
powershell -ExecutionPolicy Bypass -File scripts/install_skills.ps1 -Check
powershell -ExecutionPolicy Bypass -File scripts/install_skills.ps1
```

一个 skill + 8 份按需参考手册（`skills/README.md`）：`xanalyzer` 是唯一入口，阶段细节放在 `skills/xanalyzer/references/`，由 `stopped_at`/路由决定加载哪一份。安装脚本会同时清理旧的顶层 `xanalyzer-*` skill。

## 安全与授权

- **默认不执行原始样本**。常规路径只有静态解析、模拟执行与解释执行。
- 唯一例外：`xa devirt verify` 会运行**打过补丁的镜像**（`miniload` / `diff_payload`），必须显式 `--allow-host-exec`（或 `XA_ALLOW_HOST_EXEC=1`），应在授权且隔离的环境里跑；未授权时记 `NOT_RUN`。
- 样本视为不可信输入：只读副本放进 workspace，子进程用参数数组（不经 shell），输出路径限制在 workspace 内。
- 缺工具、缺样本、门禁未授权 → `NOT_RUN`，不得写成 PASS。

## 状态

`docs/`、`skills/`、`tests/` 与实现同步；样本门控测试（VMP / Themida / TVM / APK）在没有样本时 `SKIPPED ... NOT_RUN`。

分析对象必须是你拥有或已获授权分析的样本。本项目不提供绕过商业保护的分发能力，也不对保护强度作承诺。
