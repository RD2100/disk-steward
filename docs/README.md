# 文档地图

本仓是 disk-steward 软件正本仓（源码、配置规则、脚本、测试、构建说明、发布资产）。文档入口：

- 根入口：[README.md](../README.md) — 构建、测试、用法、规则配置、安全边界、发布约定
- 智能体接手：[AGENTS.md](../AGENTS.md)
- 历史归档：[docs/archive/README.md](archive/README.md)
- 技能入口（怎么用、风险边界、给 Agent 的操作说明）：https://github.com/RD2100/rd-skill/tree/main/skills/disk-steward （私有仓库，需要相应权限）

## 当前待办（TODO）

- [ ] Release `v0.2.0`：本仓公开发布后创建 tag `v0.2.0` 与正式 Release；预编译内核按该 tag 在干净构建环境重新构建，资产 `disk-steward-core-v0.2.0-windows-x64.exe` 与 `.sha256` 校验文件不入库，SHA-256 与验证记录写入 Release 说明；发布完成后把本条标为已完成。
- [x] `config/rules.json` 是通用模板，不含本机专属保护路径；本机部署用 `DISK_STEWARD_RULES` / `--config` 指向本机私有规则文件（示例 `config/rules.local.example.json` 已入库；本机私有规则不要提交）。
- [ ] 本机已安装技能目录的 `SKILL.md` 与 `references/` 与 `RD2100/rd-skill` 的 `skills/disk-steward/` 保持一致，软件升级时同步（技能入口在私有仓库，需相应权限）。
