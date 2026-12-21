# 文档地图

本仓是 disk-steward 软件正本仓（源码、配置规则、脚本、测试、构建说明、发布资产）。文档入口：

- 根入口：[README.md](../README.md) — 构建、测试、用法、规则配置、安全边界、发布约定
- 智能体接手：[AGENTS.md](../AGENTS.md)
- 历史归档：[docs/archive/README.md](archive/README.md)
- 技能入口（怎么用、风险边界、给 Agent 的操作说明）：https://github.com/RD2100/rd-skill/tree/main/skills/disk-steward （私有仓库，需要相应权限）

## 当前待办（TODO）

- [x] Release `v0.2.0` 已发布：tag `v0.2.0`（commit `b500813ba609acd755534485cfbc9ca5a7c97cda`），正式 Release https://github.com/RD2100/disk-steward/releases/tag/v0.2.0 ，资产 `disk-steward-core-v0.2.0-windows-x64.exe`（SHA-256 `023A8D39F75E7A4E391EBB342534761B149B51C92F3AA2CB30FF30E1CF83EAFF`）与 `.sha256` 校验文件不入库；CI 实况：`Governance` 通过，`Windows checks` 在 `Run smoke test` 失败（见下条）。
- [x] 修复 `scripts/recycle_exact.ps1` 保护路径 8.3 短路径/长路径别名比较缺陷（v0.2.0 `Windows checks` 暴露：`DISK_STEWARD_EXTRA_PROTECTED` 用短路径、`-LiteralPath` 用长路径时额外保护未命中）：v0.2.1 已修复 `scripts/recycle_exact.ps1` 与 Rust 保护策略的路径规范化，补短路径回归测试；版本/文档已更新。
- [x] Release `v0.2.1` 已发布：tag `v0.2.1`（commit `0980676bdefa91d3cf28479dccb8ac46f01e9bc8`），正式 Release https://github.com/RD2100/disk-steward/releases/tag/v0.2.1 ，资产 `disk-steward-core-v0.2.1-windows-x64.exe`（846,848 字节，SHA-256 `236BD11383426FB0081A94E08081674537A0C6B5A2133FBC5A77A2B6B271C6A0`）与 `disk-steward-core-v0.2.1-windows-x64.exe.sha256`（107 字节，SHA-256 `EFB1633EB56C4A9CE93C41267AB40A1FCA9D6DAC69FD4B1B402817F9DC4C157A`）不入库；CI 实况：PR #2 `Governance` run `50857567386` success、`Windows checks` run `50857567293` success；`main` `Governance` run `50858904849` success、`Windows checks` run `50858905154` success；匿名下载回验一致。
- [x] `config/rules.json` 是通用模板，不含本机专属保护路径；本机部署用 `DISK_STEWARD_RULES` / `--config` 指向本机私有规则文件（示例 `config/rules.local.example.json` 已入库；本机私有规则不要提交）。
- [ ] 本机已安装技能目录的 `SKILL.md` 与 `references/` 与 `RD2100/rd-skill` 的 `skills/disk-steward/` 保持一致，软件升级时同步（技能入口在私有仓库，需相应权限）。
