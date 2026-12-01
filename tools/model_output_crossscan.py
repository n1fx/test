#!/usr/bin/env python3
"""Targeted cross-reference scan for conversation-model text and Android output sinks."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

ZIP=Path("work/ChatGPT_APK.zip"); EX=Path("work/extracted"); OUT=Path("analysis")
MODEL=("Lbqy;","bqy")
SINKS=("setPrimaryClip","startActivity","setResult","sendBroadcast","notify","write","putExtra","onActivityResult","getText","toString","append")
def main():
 EX.mkdir(parents=True,exist_ok=True); OUT.mkdir(parents=True,exist_ok=True)
 with zipfile.ZipFile(ZIP) as z:z.extractall(EX)
 report=["Targeted model-reference and Android output-sink cross scan (static; no runtime proof)"]
 total=0
 for p in sorted(EX.rglob("*.apk")):
  try: _,dexes,_=AnalyzeAPK(str(p))
  except Exception as e: report.append(f"APK parse error {p}: {e}");continue
  for di,dex in enumerate(dexes):
   for c in dex.get_classes():
    for m in c.get_methods():
     code=m.get_code()
     if not code:continue
     ins=list(code.get_bc().get_instructions())
     outs=[i.get_output() for i in ins]
     text="\n".join(outs)
     # Narrow selection: references to model type or likely text/sink method combination.
     hitmodel=any(x in text for x in MODEL)
     hitsink=any(x in text for x in SINKS)
     if not hitmodel and not hitsink:continue
     if hitmodel or (hitsink and any(x in text.lower() for x in ("intent","clipboard","notification","result","text"))):
      report.append(f"\n## {p.name} dex{di+1} {c.get_name()}->{m.get_name()}{m.get_descriptor()} model={hitmodel}")
      for i in ins[:220]:report.append(f" {i.get_name()} {i.get_output()}")
      if len(ins)>220:report.append(f" ... {len(ins)-220} instructions omitted")
      total+=1
 report.append(f"\nCandidate methods: {total}")
 (OUT/"model_output_crossscan.txt").write_text("\n".join(report),encoding="utf-8")
 print("Candidate methods:",total)
if __name__=="__main__":main()
