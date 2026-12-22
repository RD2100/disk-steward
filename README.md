# disk-steward

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![core version](https://img.shields.io/badge/core-0.2.1-blue.svg)

disk-steward 是一个给 Windows 用的本地磁盘清理工具。它会先只读扫描目录，告诉你哪些缓存和构建产物可以清理、占了多少空间、风险高不高；**只有你明确同意以后，它才会按精确路径把选中的东西送进回收站**，并留下能导出的清理台账。

它适合想清理磁盘、又怕误删东西的人，也适合把“扫描 → 列候选 → 你确认 → 执行 → 记账”这套流程交给 AI Agent 去跑的人。它不是一键加速工具，不会自动清空回收站，也不会替你做删除决定。

## 定位

- 为什么做：给 Windows 用的本地磁盘清理工具——先只读扫描，列出可清理的缓存/构建产物、占多少、风险多高；只有你明确同意，才按精确路径把选中的东西送进回收站，并留一份能导出的台账。
- 给谁用：想清理磁盘又怕误删的 Windows 用户，以及替用户跑「扫描 → 列候选 → 确认 → 执行 → 记账」的 AI Agent（配 rd-skill 里的技能入口）。
- 什么算做成：Windows x64 上能跑通「只读扫描 → 候选计划 → 预检 → 人工确认/批准 → 只送回收站 → CSV 台账」全流程，保护目录、链接、时间窗这些安全校验都生效，测试和 CI 通过（v0.2.1 已达到）；README「常见问题与已知限制」里还没做的（原始 NTFS/MFT 解析、并行扫描、Windows 原生回收站接口、SQLite 台账、按文件内容判重）算后续。
- 不做什么：不做一键加速、不做一键全自动清空；不自动清空回收站；不替用户做删除决定；不把回收失败降级成永久删除；不跟随 junction / symlink / reparse point；不适配非 Windows；本仓不放技能文档（SKILL.md、references 在 RD2100/rd-skill）；不提交 exe、target/、scripts/bin/ 和本机私有规则。

## 现在

- 状态：主线，v0.2.1 已公开发布（2026-12-22，带预编译内核）；main 最新 bbeefe0。
- 下一步：把本机已装技能目录的 SKILL.md、references 与 RD2100/rd-skill 的 skills/disk-steward/ 对齐（docs/README.md 里唯一没勾的 TODO）；按需补 README 已知限制里的未实现项。
- 已知坑：v0.2.0 有 Windows 8.3 短路径保护绕过缺陷，现已标成旧版并撤下资产，别再用；「已送回收站」不等于空间已释放；回收站有容量上限，大文件可能装不进、部分方式下会被直接删除；盘根 X:\ 不能直接清，整盘要按顶层目录分段扫；扫描限额默认 200,000 项 / 300 秒（硬上限 4,000,000 / 14,400），被截断的 inventory.json 会被 plan 拒绝；批准 2 小时有效、确认时间不能超前 300 秒；只支持 Windows x64 + Python 3.13 + PowerShell 7；扫描目前是单线程。

## 入口

- 时间线：[docs/时间线.md](docs/时间线.md)
- 资料索引：[docs/资料索引.md](docs/资料索引.md)
- 运行/验证：`cargo test --locked --manifest-path scripts/disk_steward_core/Cargo.toml`、`python tests/test_smoke.py`；GitHub Actions 有 Governance、Windows checks 两个工作流
- 关键文档：[AGENTS.md](AGENTS.md)、[docs/README.md](docs/README.md)、[docs/archive/README.md](docs/archive/README.md)、[Releases](https://github.com/RD2100/disk-steward/releases)、技能入口 https://github.com/RD2100/rd-skill/tree/main/skills/disk-steward

## 目录

- [这是什么](#这是什么)
- [为什么用它](#为什么用它)
- [真实输出示例](#真实输出示例)
- [下载与安装](#下载与安装)
- [最短可用流程](#最短可用流程)
- [常用用法](#常用用法)
- [安全边界](#安全边界)
- [配置说明](#配置说明)
- [退出码与输出文件](#退出码与输出文件)
- [开发与测试](#开发与测试)
- [常见问题与已知限制](#常见问题与已知限制)
- [项目状态与验证](#项目状态与验证)
- [License](#license)
- [项目导航](#项目导航)

## 这是什么

- 输入：一个你要检查的目录，比如某个项目的 `node_modules`、`dist`、`build`、`__pycache__`。
- 做什么：只读扫描 → 按名字规则列出候选 → 生成计划 → 预检 → 你确认 → 生成批准记录 → 送回收站 → 导出 CSV 台账。
- 给谁用：Windows 用户，以及替用户跑清理流程的 AI Agent（配合技能入口使用，见 [项目导航](#项目导航)）。
- 不适合：想一键全自动清空磁盘的人；想靠它替代备份的人；非 Windows 系统。

内核用 Rust 写（`scripts/disk_steward_core/`），`scripts/disk_steward.py` 只是一个很薄的启动器：找到编译好的内核，补上默认规则路径，再把参数和退出码原样传过去。扫描、分类、预检、批准、回收、台账都在内核里。

## 为什么用它

- **先只看，不动手**：扫描阶段不删任何东西，你拿到的是候选清单，不是已经执行过的删除。
- **删什么由你定**：名字规则只用来列候选，真正删除必须按候选 ID 和精确路径批准，没有自动放行。
- **默认只送回收站**：回收失败就记失败并退出，绝不偷偷改成永久删除。
- **有预检兜底**：执行前会重新检查路径、受保护目录和链接，任何一项不过就整批不删。
- **全程留痕**：每次执行都写 `ledger.jsonl`，可导出 CSV，删了啥、成没成都有记录。
- **规则能改**：保护目录和候选规则都在配置文件里，不在代码里写死。
- **不跟随链接**：junction、symlink、reparse point 只标记、不进入。

## 真实输出示例

下面是在一个临时示例目录上实际运行得到的输出（为了让命令更好读，路径已换成 `<示例目录>`，其他字段没改）。示例目录里有 `app\__pycache__`、`web\node_modules`、`web\dist`、`build` 和一个 `src\main.py`。

```powershell
python scripts\disk_steward.py scan <示例目录> --out <示例目录>\_out
```

```text
{"candidates":4,"entries":13,"locked":0,"ok":true,"out_dir":"<示例目录>\\_out","truncated":false}
```

```powershell
python scripts\disk_steward.py plan <示例目录>\_out\inventory.json --out <示例目录>\_out
```

```text
{"candidates":4,"locked":0,"ok":true,"plan":"<示例目录>\\_out\\plan.json","risk_counts":{"backup_required":3,"locked":0,"review":3,"safe":1}}
```

`plan.json` 里每个候选都带 ID、路径、大小、风险等级和理由。把这份 JSON 整理成表格，就是下面这样：

| 候选 ID | 路径 | 大小 | 风险 | 理由 |
|---|---|---|---|---|
| `cand_4098aa1ceb7360d8` | `<示例目录>\build` | 5,002 字节 | review | `name:build` |
| `cand_062297e4e0ee1ea4` | `<示例目录>\app\__pycache__` | 1,202 字节 | safe | `name:__pycache__` |
| `cand_99f6ddaea19bfecf` | `<示例目录>\web\dist` | 24,002 字节 | review | `name:dist` |
| `cand_38427ed4996ef506` | `<示例目录>\web\node_modules` | 302 字节 | review | `name:node_modules` |

`src\main.py` 不在候选里，因为它的名字不匹配任何清理规则。风险等级只是提示：`safe` 代表通常是缓存，`review` 代表要再看一眼，最终删不删都由你决定。

## 下载与安装

需要：Windows x64、Python 3.13、PowerShell 7（`pwsh`）。内核本身不依赖 Python，但启动器 `scripts/disk_steward.py` 和回收脚本 `scripts/recycle_exact.ps1` 需要它们。

### 方式一：下载预编译内核（推荐）

1. 打开本仓库的 [Releases](https://github.com/RD2100/disk-steward/releases) 页面，找到 v0.2.1 对应的 Release，下载这两个文件：
   - `disk-steward-core-v0.2.1-windows-x64.exe`
   - `disk-steward-core-v0.2.1-windows-x64.exe.sha256`
2. 核对哈希（两个值应一致，大小写不敏感）：

   ```powershell
   Get-FileHash .\disk-steward-core-v0.2.1-windows-x64.exe -Algorithm SHA256
   Get-Content .\disk-steward-core-v0.2.1-windows-x64.exe.sha256
   ```

3. 下载本仓库代码（`git clone https://github.com/RD2100/disk-steward.git`，或在 Releases 页面下载 Source code 压缩包并解压）。
4. 把校验过的内核放到仓库的固定位置 `scripts\bin\disk-steward-core.exe`：

   ```powershell
   New-Item -ItemType Directory -Force scripts\bin | Out-Null
   Copy-Item .\disk-steward-core-v0.2.1-windows-x64.exe .\scripts\bin\disk-steward-core.exe
   ```

5. 确认能用：

   ```powershell
   python --version
   pwsh --version
   python scripts\disk_steward.py --version
   ```

   最后一条应输出 `disk-steward-core 0.2.1`。

### 方式二：从源码构建

需要 Rust 稳定版工具链（本仓库按 cargo/rustc 1.100.1 验证）。在仓库根目录执行：

```powershell
# 1) Rust 单测（全部通过）
cargo test --locked --manifest-path scripts\disk_steward_core\Cargo.toml

# 2) 构建 release 内核
cargo build --release --locked --manifest-path scripts\disk_steward_core\Cargo.toml

# 3) 把内核放到启动器固定寻找的位置
New-Item -ItemType Directory -Force scripts\bin | Out-Null
Copy-Item scripts\disk_steward_core\target\release\disk-steward-core.exe scripts\bin\disk-steward-core.exe

# 4) 冒烟测试（只用系统临时目录夹具，不扫描真实数据盘）
python tests\test_smoke.py
```

本仓库不提交编译产物：`scripts/bin/`、`target/`、`*.exe` 都在 `.gitignore` 里。想换别处的内核做测试，可以设置 `DISK_STEWARD_CORE_EXE`。

## 最短可用流程

设 `<要清理的目录>` 是你要检查的目录，`<输出目录>` 是放扫描结果和台账的文件夹。下面的命令都在仓库根目录（或装好内核的技能目录）执行。

### 1. 只读扫描

```powershell
python scripts\disk_steward.py scan <要清理的目录> --out <输出目录>
```

会写出 `inventory.json` 和 `summary.json`。平时只看 `summary.json` 就够了：`entries` 是扫到的条目数，`total_bytes` / `logical_bytes` 是逻辑大小，`physical_bytes` 是硬链接去重后的实际占用，`truncated` 表示有没有扫到限额而中断，`top_dirs[].contains_reparse` 表示里面有没有链接类目录。

### 2. 生成候选

```powershell
python scripts\disk_steward.py plan <输出目录>\inventory.json --out <输出目录>
```

写出 `plan.json`。打开看 `candidates` 里的 `id`、`path`、`size_bytes`、`risk`、`reason`，挑出你同意清理的候选 ID。如果 `inventory.json` 是截断的（`truncated: true`），这一步会直接拒绝。

### 3. 预检选中的候选

```powershell
python scripts\disk_steward.py precheck <输出目录>\plan.json --ids <id1,id2> --out <输出目录>\precheck.json
```

返回码为 0 且 `precheck.json` 里 `ok` 为 `true` 才继续。预检不过，整批一个都不会删。

### 4. 写确认文件并生成批准

先拿到明确同意：自己动手就由你自己确认；让 Agent 跑，就必须先在聊天里问清楚、等你说同意。然后由 Agent 如实写出 `confirmation.json`：

```json
{
  "source": "chat",
  "plan_hash": "<plan.json 原始字节的 SHA-256，小写十六进制>",
  "ids": ["<id1>", "<id2>"],
  "confirmation_text": "<用户确认原话，1 到 2000 字>",
  "confirmed_at": "<用户确认时的 UTC 时间，RFC3339 格式，例如 2026-12-21T10:00:00Z>",
  "conversation_ref": "可选：聊天或会话标识"
}
```

`plan_hash` 这样算：

```powershell
(Get-FileHash <输出目录>\plan.json -Algorithm SHA256).Hash.ToLower()
```

然后生成批准文件：

```powershell
python scripts\disk_steward.py approve <输出目录>\plan.json --ids <id1,id2> --confirmation <输出目录>\confirmation.json --out <输出目录>\approval.json
```

`confirmed_at` 不能比当前时间超前 300 秒以上；批准从确认时刻起 2 小时内有效，过期要重新确认。校验不过退出码是 4。

### 5. 先预览，再执行

```powershell
python scripts\disk_steward.py apply <输出目录>\plan.json --ids <id1,id2> --dry-run
```

`--dry-run` 不删东西，只走一遍流程给你看。确认没问题再执行：

```powershell
python scripts\disk_steward.py apply <输出目录>\plan.json --ids <id1,id2> --approval <输出目录>\approval.json --execute
```

`--execute` 必须同时带有效的 `--approval`，并且会重新预检一遍。默认把记录写到 `<输出目录>\ledger.jsonl`，可以用 `--ledger <路径>` 改。

### 6. 导出清理台账

```powershell
python scripts\disk_steward.py ledger <输出目录>\ledger.jsonl --out <输出目录>\ledger.csv
```

做完把成功和失败的数量、台账路径一起告诉用户。注意：**“已送回收站”不等于“已释放空间”**，空间要等回收站被清空后才真正回来。

## 常用用法

```powershell
# 看一个目录有多大（只看汇总，不生成计划）
python scripts\disk_steward.py scan <要清理的目录> --out <输出目录>

# 大目录放宽扫描限额（默认 200,000 项 / 300 秒；硬上限 4,000,000 项 / 14,400 秒）
python scripts\disk_steward.py scan <要清理的目录> --out <输出目录> --max-entries 4000000 --max-seconds 14400

# 换一份本机规则文件（也可以设环境变量 DISK_STEWARD_RULES）
python scripts\disk_steward.py scan <要清理的目录> --out <输出目录> --config <本机规则.json>

# 只在回收入口追加额外保护目录（英文分号分隔，内核不读这个变量）
$env:DISK_STEWARD_EXTRA_PROTECTED = "D:\示例\我的资料;E:\示例\存档"
python scripts\disk_steward.py apply <输出目录>\plan.json --ids <id1,id2> --approval <输出目录>\approval.json --execute
```

## 安全边界

这些规则是说给使用者和 Agent 听的，也是它敢帮你清理的底气：

- **只给候选，不自动删**：名字规则只负责列出候选。任何删除都必须按候选 ID 和精确路径批准，没有“自动放行”。
- **人工确认是唯一入口**：你只需要在聊天里确认“哪些能删、哪些不能删”。Agent 负责列候选、讲风险、如实记录你的决定，不能替你决定。`approve` 只核对确认文件的内容和绑定关系，不验证聊天身份——所以“没拿到你的真实同意就不许写 `confirmation.json`”要靠 Agent 自己守规矩。
- **默认只送回收站**：回收失败就记失败并退出，不会降级成永久删除。程序不会自动清空回收站。
- **回收站有容量上限**：大文件或大目录可能装不进回收站，部分回收方式下会被直接永久删除。清大文件前先看看回收站还剩多少容量，别把回收站当成大文件的后悔药。
- **不碰受保护目录**：默认保护 `C:\Windows`、`C:\Program Files`、`C:\Program Files (x86)`、`C:\ProgramData`、`%SystemRoot%`、`%ProgramFiles%`、`%ProgramFiles(x86)%`、`%ProgramData%`、`%SKILL_DIR%` 等子树，以及 `%USERPROFILE%`；跳过 `$RECYCLE.BIN`、`System Volume Information`。盘根（如 `C:\`）和受保护子树的上级目录会被直接拒绝。
- **不跟随链接**：junction、symlink、reparse point 只做标记，不会钻进去删东西。
- **不替你判断唯一资料**：候选如果是资料、归档、项目根或者你拿不准的东西，请单独确认；重要资料别交给任何清理工具。
- **有时间窗**：确认时间不能超前 300 秒以上；批准 2 小时内有效。

## 配置说明

- **通用配置** `config/rules.json`：所有规则都在这里，不含任何本机专属路径。它分三块：扫描限额（`scan`）、受保护路径（`protected.subtree` / `exact` / `forbidden_components`）、候选规则（`candidate_rules`，名字对应风险等级）。
- **本机私有配置**：把 `config/rules.local.example.json` 复制到本机私有位置（比如 `%USERPROFILE%\disk-steward\rules.json`），按你的情况增删 `protected.subtree`，再用 `--config <文件>` 或环境变量 `DISK_STEWARD_RULES` 指过去。本机私有规则不要提交到仓库。
- **优先级**：`--config` 高于 `DISK_STEWARD_RULES`；两个都没有时，启动器 `scripts/disk_steward.py` 会用仓库里的 `config/rules.json`。配置文件缺失或格式不合法会直接退出（退出码 2），没有内置兜底。
- **一次只读一个配置**：内核不会把多个配置文件合并。

| 环境变量 | 作用 |
|---|---|
| `DISK_STEWARD_RULES` | 规则文件路径（`--config` 优先） |
| `DISK_STEWARD_EXTRA_PROTECTED` | 只给 `scripts/recycle_exact.ps1` 用的额外保护目录（英文分号分隔）；内核的 scan / plan / precheck / apply 不读它 |

`DISK_STEWARD_EXTRA_PROTECTED` 和规则文件里的保护路径都会先把 8.3 短路径名与长路径、大小写、正反斜杠和尾斜杠统一规范化，再做包含关系比较。额外保护条目如果不是盘符绝对路径、或包含通配符、UNC/设备路径、`..`，回收脚本会直接报错拒绝（失败即关闭），不会静默忽略。
| `DISK_STEWARD_CORE_EXE` | 只给 `tests/test_smoke.py` 指定别处已构建的内核 |

## 退出码与输出文件

| 退出码 | 含义 |
|---|---|
| `0` | 成功 |
| `1` | 预检或安全校验失败，整批一个都不删 |
| `2` | 参数、路径写法或规则配置有错 |
| `3` | 预检通过后，执行时部分失败 |
| `4` | 批准无效、过期、缺失，或者 `confirmation.json` 的字段、绑定、时间不合法 |

| 文件 | 哪一步写出 | 内容 |
|---|---|---|
| `inventory.json` | `scan` | 全量扫描清单（给脚本看的，别整份贴进聊天） |
| `summary.json` | `scan` | 扫描汇总，看这个就够了 |
| `plan.json` | `plan` | 候选列表，含 ID、路径、大小、风险、理由 |
| `precheck.json` | `precheck` | 预检结果和错误 |
| `confirmation.json` | 你或 Agent 按用户确认写 | 用户确认原话、时间、候选 ID、计划哈希 |
| `approval.json` | `approve` | 批准记录（2 小时有效） |
| `ledger.jsonl` | `apply` | 每次执行一行记录 |
| `ledger.csv` | `ledger` | 导出的清理台账 |

## 开发与测试

```powershell
cargo test --locked --manifest-path scripts\disk_steward_core\Cargo.toml
python tests\test_smoke.py
```

- 测试只用系统临时目录里的夹具（`%TEMP%`），不扫描真实数据盘，不触发真实回收成功。
- 目录说明：`scripts/disk_steward_core/` 是 Rust 内核；`scripts/disk_steward.py` 是启动器；`scripts/recycle_exact.ps1` 负责按精确路径送回收站；`config/` 是规则；`tests/test_smoke.py` 是冒烟测试；`.github/workflows/` 里是 `Governance` 和 `Windows checks` 两个工作流。
- 本仓库只放软件正本。技能入口（`SKILL.md`、`references/`，写给 Agent 看的操作说明）在私有仓库 [RD2100/rd-skill](https://github.com/RD2100/rd-skill) 的 `skills/disk-steward/` 目录，需要对应的访问权限。
- 不提交预编译内核、`target/` 或 `scripts/bin/`；发布相关约定见 [docs/README.md](docs/README.md)，接手规则见 [AGENTS.md](AGENTS.md)。

## 常见问题与已知限制

**Q：扫描会把东西删掉吗？**

不会。`scan` 和 `plan` 只读。真正可能动文件的只有 `apply --execute`，而且必须带有效批准、重新过预检。

**Q：能直接清理整个 `C:\` 吗？**

不能直接对盘根跑。盘根 `X:\` 会被拒绝；整盘只读扫描要按盘根下面的顶层目录分段执行，跳过受保护子树和 `$RECYCLE.BIN`、`System Volume Information` 等目录。分段结果不会自动合并。

**Q：扫描到一半停了，提示 `truncated: true` 怎么办？**

说明碰到了限额（默认 200,000 条 / 300 秒）。换更小的目录，或者显式传 `--max-entries`、`--max-seconds` 放宽（硬上限 4,000,000 条 / 14,400 秒）。截断的清单会被 `plan` 拒绝，不能拿去删。

**Q：为什么有些垃圾目录没列出来？**

候选是按 `config/rules.json` 里的名字规则找的，不在规则里的名字不会成为候选。可以按需要改自己的本机规则文件。

**Q：`approve` 退出码 4 是为什么？**

多半是 `confirmation.json` 里的 `plan_hash` 和当前 `plan.json` 对不上、`ids` 不一致、`confirmation_text` 为空、`confirmed_at` 超前超过 300 秒，或者确认已经超过 2 小时。重新确认一遍即可。

**Q：回收失败会怎样？**

不会转成永久删除。全部失败或部分失败会如实记进台账，分别以非零退出码返回（部分失败是 3）。

**Q：删完空间怎么没多出来？**

东西还在回收站里。只有清空回收站之后，空间才会真正释放。

**Q：为什么扫描比一些工具慢？**

当前是单个线程逐项遍历；NTFS 卷上会走目录项批量枚举的快路径，非 NTFS 卷会自动回退到逐项慢路径。原始 NTFS/MFT 解析、并行扫描、Windows 原生回收站接口、SQLite 台账、按文件内容判重都还没实现。

**v0.2.1 修复说明（8.3 短路径保护）：** v0.2.0 的 `scripts/recycle_exact.ps1` 只做字符串前缀比较，当 `DISK_STEWARD_EXTRA_PROTECTED` 用 8.3 短路径别名（如 `C:\Users\RUNNER~1\...`）而目标是长路径时，额外保护可能匹配不上。v0.2.1 已修复：回收脚本和 Rust 内核先把短路径/长路径、大小写、正反斜杠、尾斜杠统一规范化，再判断保护目录重叠（含保护目录自身、祖先和目标在保护内三种关系）；新增短路径回归测试并在本地与 CI 通过（见下）。额外保护配置非法时会直接拒绝回收（失败即关闭）。

## 项目状态与验证

- 当前源码版本：v0.2.1（见 `scripts/disk_steward_core/Cargo.toml`）；tag `v0.2.1` 指向合并提交 `0980676bdefa91d3cf28479dccb8ac46f01e9bc8`。
- 2026-12-22 本地与 CI 验证（v0.2.1）：`cargo test --locked` 55 项通过、0 项失败（含新增短路径 Rust 单测）；`python tests/test_smoke.py` 全部通过（`ALL SMOKE TESTS PASSED`，8.3 短路径探针 `active=True`，含短/长路径双向、保护自身/祖先、保护外不误伤、默认保护路径和合法现有路径 check-only 用例）；`python scripts/disk_steward.py --version` 输出 `disk-steward-core 0.2.1`。
- 预编译内核单独放在本仓 [Releases](https://github.com/RD2100/disk-steward/releases) 页面（不入库）。v0.2.1 已发布：正式 Release https://github.com/RD2100/disk-steward/releases/tag/v0.2.1 ，资产 `disk-steward-core-v0.2.1-windows-x64.exe`（846,848 字节，SHA-256 `236BD11383426FB0081A94E08081674537A0C6B5A2133FBC5A77A2B6B271C6A0`）与 `disk-steward-core-v0.2.1-windows-x64.exe.sha256`（107 字节，SHA-256 `EFB1633EB56C4A9CE93C41267AB40A1FCA9D6DAC69FD4B1B402817F9DC4C157A`）；从 tag 干净克隆构建，匿名下载回验哈希一致。v0.2.0 历史资产：tag `v0.2.0`，`disk-steward-core-v0.2.0-windows-x64.exe`（SHA-256 `023A8D39F75E7A4E391EBB342534761B149B51C92F3AA2CB30FF30E1CF83EAFF`）与 `.sha256`。每个版本的 Release 说明写明对应 tag、构建方式、SHA-256 与验证结果。
- GitHub Actions：仓库配置了 `Governance` 和 `Windows checks` 两个工作流，门禁未删改或降低。v0.2.0 曾因 `Windows checks` 在 `Run smoke test` 失败（8.3 短路径保护绕过）暴露缺陷；v0.2.1 已修复根因并通过真实 CI：PR #2 `Governance` run `50857567386` success、`Windows checks` run `50857567293` success；合并后 `main`（`0980676`）`Governance` run `50858904849` success、`Windows checks` run `50858905154` success（均 55 项单测通过、smoke 全部通过、8.3 短路径真实生效）。这里不放 CI 通过徽章。
- 待办与发布约定见 [docs/README.md](docs/README.md)。

## License

MIT，详见 [LICENSE](LICENSE)。

## 项目导航

- [AGENTS.md](AGENTS.md) — 智能体接手规则
- [docs/README.md](docs/README.md) — 文档地图与当前待办
- [docs/archive/README.md](docs/archive/README.md) — 历史归档入口
- [Releases](https://github.com/RD2100/disk-steward/releases) — 预编译内核与校验文件
- 技能入口：[RD2100/rd-skill · skills/disk-steward](https://github.com/RD2100/rd-skill/tree/main/skills/disk-steward)（私有仓库，需要访问权限）
