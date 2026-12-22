# Agent 接手说明

## 项目定位

disk-steward：Windows 本地磁盘清理软件（Rust 内核 `scripts/disk_steward_core/` + Python 启动器 `scripts/disk_steward.py` + PowerShell 回收脚本 `scripts/recycle_exact.ps1`）。

本仓是**软件正本仓**：放全部源码、配置规则、脚本、测试、构建说明与发布资产。技能入口（`SKILL.md`、`references/`）在 `RD2100/rd-skill` 的 `skills/disk-steward/`，**不要复制进本仓**。

## 接手顺序

1. [README.md](README.md) — 项目总入口、构建/测试/用法与安全边界。
2. [docs/README.md](docs/README.md) — 文档地图与当前待办（TODO）。
3. [docs/archive/README.md](docs/archive/README.md) — 历史归档与往期经验。
4. 技能入口：https://github.com/RD2100/rd-skill/tree/main/skills/disk-steward

## 工作边界

- 只做当前任务必需的最小改动；不顺手重排目录、不凭猜测删旧文件。
- 不提交密钥、令牌、`.env`、本机私有配置（含 `project.private.config.json`）、本机绝对路径或大二进制；预编译 exe 放本仓正式 Release 并登记 SHA-256（不入库）。
- 改动后执行与改动范围匹配的测试/构建，并在交付说明中写明实际命令和结果；未运行的检查必须明确说明。
- 推送、合并、发布、删除 Release 等动作遵循仓库授权与双复核要求；不 force push。

## 常用命令

```powershell
cargo test --locked --manifest-path scripts/disk_steward_core/Cargo.toml
cargo build --release --locked --manifest-path scripts/disk_steward_core/Cargo.toml
python tests/test_smoke.py
```

## 本仓特别约束

- 只放软件：Rust 源码、配置规则（`config/`）、脚本（`scripts/`）、测试（`tests/`）、构建说明与本仓发布资产。不放 `SKILL.md`、`references/`（技能在 `RD2100/rd-skill`）。
- 不提交 `scripts/bin/`、`target/`、`__pycache__/`、`*.exe`；`config/rules.json` 是通用模板，不含本机专属路径；本机私有规则用 `--config` / `DISK_STEWARD_RULES` 覆盖（示例 `config/rules.local.example.json`）。
- 测试只用临时目录夹具（`%TEMP%`），不触碰真实数据盘，不触发真实回收成功。
- 安全流程语义（扫描/计划/预检/批准/执行/回收）改动必须先过 `cargo test --locked` 与 `tests/test_smoke.py`，并同步更新 `RD2100/rd-skill` 技能入口里对应说明。

## 入口、时间线与资料索引（2026-12-22 加）

- 先读 `README.md` 顶部：定位、现在、入口。
- 来龙去脉读 `docs/时间线.md`；要原始证据查 `docs/资料索引.md`。
- 发布、重大 bug / 安全修复、关键决策、范围变化之后：在 `docs/时间线.md` 追加一行（日期 / 做了什么 / 为什么 / 结果 / 证据），并改 `README.md` 的「现在」。
- 旧文档被取代时，在开头加一行「历史资料，以 README/时间线为准」，原文不删。
