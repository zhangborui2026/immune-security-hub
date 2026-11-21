# 材料目录

本目录放**成品材料**与可重建源：

- `Aegis-Immune-项目介绍.html`：项目介绍 HTML 源（PDF/PPT 由脚本重建；PDF/PPTX 按仓库约定不入库，在本机 `dist/materials/`）；
- PDF/DOCX/PPTX 成品不纳入 Git（`.gitignore` 忽略），但保留在本机 `dist/materials/`，便于打包与交付；
- 重新生成入口：
  - 项目介绍：`docs/项目介绍-通用版.md` → `docs/ppt/` 脚本
  - 使用指南：`docs/使用指南.md`
  - 设计蓝图：根目录 `免疫型安全防御体系设计蓝图.md`
  - PRR：根目录 `Production-Readiness-Review.md`

> 根目录只保留源码、入口脚本和 Markdown 源；成品二进制统一在 `dist/`。
