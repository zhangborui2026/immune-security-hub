from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
p=r'C:\Ops\Aegis-Immune-项目介绍.pptx'
prs=Presentation(p)
SW,SH=prs.slide_width,prs.slide_height
BG=RGBColor(0x0D,0x12,0x17); PANEL=RGBColor(0x15,0x1E,0x26); ORANGE=RGBColor(0xE6,0x7E,0x2D); TEXT=RGBColor(0xF2,0xEC,0xE3); MUTED=RGBColor(0x93,0xA2,0xB1); TEAL=RGBColor(0x3F,0x9A,0x86)
def newslide(kicker,title,sub):
    s=prs.slides.add_slide(prs.slide_layouts[6])
    bg=s.shapes.add_shape(MSO_SHAPE.RECTANGLE,0,0,SW,SH); bg.fill.solid(); bg.fill.fore_color.rgb=BG; bg.line.fill.background()
    def tx(x,y,w,h,text,size=16,bold=False,color=TEXT):
        tb=s.shapes.add_textbox(Inches(x),Inches(y),Inches(w),Inches(h)); tf=tb.text_frame; tf.word_wrap=True
        para=tf.paragraphs[0]; run=para.add_run(); run.text=text; run.font.name='Microsoft YaHei'; run.font.size=Pt(size); run.font.bold=bold; run.font.color.rgb=color
        return tb
    tx(0.75,0.45,12,0.35,kicker,11,True,ORANGE)
    tx(0.75,0.85,12,0.7,title,27,True,TEXT)
    tx(0.75,1.55,12,0.45,sub,13,False,MUTED)
    return s,tx
s,tx=newslide('v2.0.1 / AI 分析','DeepSeek 为主，兼容 6 家大模型','只分析脱敏摘要；AI 只有建议权，没有执行权')
rows=[('DeepSeek','默认；deepseek-chat'),('OpenAI','gpt-4o-mini'),('Anthropic Claude','claude-3-5-sonnet'),('Google Gemini','gemini-1.5-flash'),('阿里云百炼 Qwen','qwen-plus'),('智谱 GLM','glm-4-flash')]
y=2.1
for i,(a,b) in enumerate(rows):
    col=i%2; row=i//2; x=0.8+col*6.0; yy=y+row*1.05
    box=s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE,Inches(x),Inches(yy),Inches(5.6),Inches(0.82)); box.fill.solid(); box.fill.fore_color.rgb=PANEL; box.line.color.rgb=RGBColor(0x2A,0x38,0x45)
    tf=box.text_frame; tf.text=a+'  ·  '+b; tf.paragraphs[0].font.name='Microsoft YaHei'; tf.paragraphs[0].font.size=Pt(13); tf.paragraphs[0].font.color.rgb=TEXT
tx(0.8,5.45,11.8,0.8,'安全约束：API Key 用 DPAPI 加密；默认离线；只发脱敏摘要；输出 JSON 建议，执行由策略引擎 + 管理员确认。',11,False,MUTED)

s,tx=newslide('v2.0.1 / 杀毒','Defender 扫描：先抚后剿','默认只检测、不删文件；管理员批准后才修正')
steps=[('1  抚（默认）','MpCmdRun -Scan -ScanType 3 -File <path> -DisableRemediation\n只检测、保留证据、不删除'),('2  报告','返回 clean / detected；写入控制台与审计日志'),('3  剿（需批准）','管理员确认后 Defender 实际修正；路径参数数组、无 shell'),('4  边界','不自建病毒库；不替代 Defender；不自动执行 AI 建议')]
y=2.0
for a,b in steps:
    box=s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE,Inches(0.8),Inches(y),Inches(11.8),Inches(0.95)); box.fill.solid(); box.fill.fore_color.rgb=PANEL; box.line.color.rgb=RGBColor(0x2A,0x38,0x45)
    tf=box.text_frame; tf.word_wrap=True; tf.text=a; tf.paragraphs[0].font.name='Microsoft YaHei'; tf.paragraphs[0].font.size=Pt(14); tf.paragraphs[0].font.bold=True; tf.paragraphs[0].font.color.rgb=ORANGE
    p2=tf.add_paragraph(); p2.text=b; p2.font.name='Microsoft YaHei'; p2.font.size=Pt(11); p2.font.color.rgb=TEXT
    y+=1.12
tx(0.8,6.85,12,0.3,'原则：以抚为主、以剿为柱；不是“发现即删除”。',10,True,TEAL)
prs.save(p)
print('slides',len(prs.slides),'saved',p)