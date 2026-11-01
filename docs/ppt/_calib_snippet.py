# ---------------- S12 自我校准：领先在哪 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '自我校准：我领先在哪，不领先在哪', '有朋友说"你做的的是领先的"——拆开看，只在交叉点上成立')

card(s, Inches(0.9), Inches(1.72), Inches(3.85), Inches(3.05), fill=RGBColor(0xE9, 0xF3, 0xF0), border=TEAL)
text(s, Inches(1.1), Inches(1.84), Inches(3.5), Inches(0.35), '✓ 真正领先的', 16, bold=True, color=TEAL)
text(s, Inches(1.1), Inches(2.2), Inches(3.5), Inches(2.4),
     '· 免疫耐受一等公民：统一清单 + 生命周期工具\n· Git 即免疫记忆：可追溯、可回滚\n· 实弹取证而非架构图：IFEO → EventID 13 → R16 → 回滚验证\n· 可核验台账：62 测试 / CI 5-5 / SBOM 130 / AI-CAP 哈希链', 11, color=INK, line_spacing=1.5)

card(s, Inches(4.92), Inches(1.72), Inches(3.85), Inches(3.05), fill=RGBColor(0xFB, 0xEF, 0xE6), border=COPPER)
text(s, Inches(5.12), Inches(1.84), Inches(3.5), Inches(0.35), '✗ 明确不领先的', 16, bold=True, color=COPPER)
text(s, Inches(5.12), Inches(2.2), Inches(3.5), Inches(2.4),
     '· 内核深度：无 EDR 驱动，minifilter 仅到骨架（未编译）\n· 学术规范：无预印本 / 无第三方时间戳 / 无大样本\n· 生产就绪：TRL 4–5，三条结构性上限\n· 生态：无模板市场、无云端管控', 11, color=INK, line_spacing=1.5)

card(s, Inches(8.94), Inches(1.72), Inches(3.5), Inches(3.05), fill=CARD, border=LINE)
text(s, Inches(9.14), Inches(1.84), Inches(3.1), Inches(0.35), '🧭 "意识"证据', 16, bold=True, color=INK)
text(s, Inches(9.14), Inches(2.2), Inches(3.1), Inches(2.4),
     '· 红队推演 5 条攻击路径\n· PRR 三条结构性上限\n· 62 测试抓出"永不匹配"真 Bug\n· 三次追问三次返工：单测 → 白皮书 → 愿景', 11, color=INK, line_spacing=1.5)

text(s, Inches(0.9), Inches(5.0), Inches(11.5), Inches(0.5),
     '结论：赢不了"最强"，但很难输给一个"知道自己弱在哪"的人。', 14, bold=True, color=COPPER)
notes(s, '这一页回答"你凭什么说领先"。策略是主动拆解：先讲真领先的四条（都在"个人可部署 + 可核验"这个交叉点），再讲四类不领先（内核/学术/生产/生态），最后给"意识证据"。评委听完会觉得这个人没有自我膨胀——而"知道自己弱在哪"本身就是稀缺能力。')

