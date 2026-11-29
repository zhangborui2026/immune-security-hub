from pptx import Presentation
p=r'C:\Ops\Aegis-Immune-项目介绍.pptx'
prs=Presentation(p)
lst=prs.slides._sldIdLst
ids=list(lst)
new=ids[-2:]
for e in new: lst.remove(e)
for i,e in enumerate(new): lst.insert(8+i,e)
prs.save(p)
print('slides',len(prs.slides),'moved')