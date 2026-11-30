#!/usr/bin/env python3
"""Trace PROCESS_TEXT handlers with full method bodies and result-return sites."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK
APK_DIR=Path("work/extracted"); ZIP=Path("work/ChatGPT_APK.zip"); OUT=Path("analysis")
TOKENS=("android.intent.action.PROCESS_TEXT","android.intent.extra.PROCESS_TEXT","setResult(","getCharSequenceExtra","getStringExtra","RESULT_OK")
def main():
 OUT.mkdir(parents=True,exist_ok=True); APK_DIR.mkdir(parents=True,exist_ok=True)
 with zipfile.ZipFile(ZIP) as z: z.extractall(APK_DIR)
 report=["PROCESS_TEXT full-method trace"]
 seen=set()
 for apkpath in sorted(APK_DIR.rglob("*.apk")):
  try: _,dexes,_=AnalyzeAPK(str(apkpath))
  except Exception as e: report.append(f"\n{apkpath.name}: {e}"); continue
  for di,dex in enumerate(dexes):
   for cls in dex.get_classes():
    cn=cls.get_name()
    for m in cls.get_methods():
     code=m.get_code()
     if not code: continue
     ins=list(code.get_bc().get_instructions()); outs=[i.get_output() for i in ins]
     joined="\n".join(outs)
     # Keep full method if it handles PROCESS_TEXT, reads its payload, or returns a result.
     if not any(t.lower() in joined.lower() for t in TOKENS): continue
     key=(apkpath.name,di,cn,m.get_name(),m.get_descriptor())
     if key in seen: continue
     seen.add(key)
     report.append(f"\n## {apkpath.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()}")
     for i in ins: report.append(f"  {i.get_name()} {i.get_output()}")
 report.append(f"\n\nFull methods captured: {len(seen)}. Static analysis only.")
 (OUT/"process_text_result_inspection.txt").write_text("\n".join(report),encoding="utf-8")
 print(f"Wrote {len(seen)} full method bodies")
if __name__=="__main__": main()
