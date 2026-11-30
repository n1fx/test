#!/usr/bin/env python3
"""Trace PROCESS_TEXT dispatch into the concrete obfuscated handlers."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

APK_DIR=Path("work/extracted")
ZIP=Path("work/ChatGPT_APK.zip")
OUT=Path("analysis")
TARGETS=("Lcom/openai/chatgpt/MainActivity;","Loxb0;","Lfb51;")
API_NEEDLES=("getIntent","getCharSequenceExtra","getStringExtra","getParcelableExtra","setResult","putExtra","finish","onNewIntent","RESULT_OK","RESULT_CANCELED","EXTRA_PROCESS_TEXT","PROCESS_TEXT")
def main():
    OUT.mkdir(parents=True,exist_ok=True); APK_DIR.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(ZIP) as z: z.extractall(APK_DIR)
    report=["PROCESS_TEXT dispatch trace: MainActivity -> Loxb0 / fb51; Android result API cross-reference"]
    found=set()
    for apkpath in sorted(APK_DIR.rglob("*.apk")):
        try: _,dexes,_=AnalyzeAPK(str(apkpath))
        except Exception as e: report.append(f"\n{apkpath.name}: {e}"); continue
        for di,dex in enumerate(dexes):
            for cls in dex.get_classes():
                cn=cls.get_name()
                if cn in TARGETS:
                    found.add(cn); report.append(f"\n## {apkpath.name} dex{di+1} {cn}")
                    for m in cls.get_methods():
                        code=m.get_code()
                        if not code: continue
                        report.append(f"\n### {m.get_name()}{m.get_descriptor()}")
                        for ins in code.get_bc().get_instructions():
                            report.append(f"  {ins.get_name()} {ins.get_output()}")
                else:
                    for m in cls.get_methods():
                        code=m.get_code()
                        if not code: continue
                        ins=list(code.get_bc().get_instructions())
                        outs=[i.get_output() for i in ins]
                        joined=" ".join(outs)
                        if any(n in joined for n in ("Loxb0;->","Lfb51;->")) or any(n.lower() in joined.lower() for n in API_NEEDLES):
                            report.append(f"\n## XREF {apkpath.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()}")
                            for i in ins:
                                o=i.get_output()
                                if any(n in o for n in ("Loxb0;->","Lfb51;->")) or any(n.lower() in o.lower() for n in API_NEEDLES):
                                    report.append(f"  {i.get_name()} {o}")
    report.append("\n\nFound target classes: "+", ".join(sorted(found)))
    report.append("Static analysis only; runtime return values and UI effects remain unproven.")
    (OUT/"process_text_result_inspection.txt").write_text("\n".join(report),encoding="utf-8")
    print(f"Wrote {len(report)} report lines; target classes found: {sorted(found)}")
if __name__=="__main__": main()
