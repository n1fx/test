#!/usr/bin/env python3
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK
ZIP=Path('work/ChatGPT_APK.zip'); EX=Path('work/extracted'); OUT=Path('analysis')
TARGET={'Lz8v;','Ly1w0;','Ln2k0;','Ldfr;','Lnv2;','Landroidx/compose/ui/platform/AndroidComposeView;'}
TOKENS=('Lbqy;','Le951;','AnnotatedString','AccessibilityNodeInfo','getText(','setText(','getSemanticsOwner','Semantics')
def main():
 EX.mkdir(parents=True,exist_ok=True); OUT.mkdir(parents=True,exist_ok=True)
 with zipfile.ZipFile(ZIP) as z:z.extractall(EX)
 out=['Focused bqy -> Compose -> accessibility trace (static only)']
 for apk in sorted(EX.rglob('*.apk')):
  try: _,dexes,_=AnalyzeAPK(str(apk))
  except Exception as e: out.append(str(e)); continue
  for di,dex in enumerate(dexes):
   for cls in dex.get_classes():
    cn=cls.get_name()
    if cn not in TARGET: continue
    out.append(f'\n### {cn} dex{di+1}')
    for m in cls.get_methods():
     code=m.get_code()
     if not code: continue
     ins=list(code.get_bc().get_instructions()); lines=[f'{i.get_name()} {i.get_output()}' for i in ins]
     if not any(t in '\n'.join(lines) for t in TOKENS): continue
     out.append(f'\n## {m.get_name()}{m.get_descriptor()} ({len(lines)} insns)')
     keep=set()
     for n,line in enumerate(lines):
      if any(t in line for t in TOKENS): keep.update(range(max(0,n-5),min(len(lines),n+7)))
     last=-2
     for n in sorted(keep):
      if n>last+1: out.append(' ...')
      out.append(f'{n:04d}: {lines[n]}'); last=n
 (OUT/'model_to_accessibility_trace.txt').write_text('\n'.join(out),encoding='utf-8')
 print('focused trace complete')
if __name__=='__main__': main()
