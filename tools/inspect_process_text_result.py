#!/usr/bin/env python3
"""Limited static inspection of public Android text-share entry handling."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

APK_DIR=Path("work/extracted")
ZIP=Path("work/ChatGPT_APK.zip")
OUT=Path("analysis")
TOKENS=("process_text","extra_process_text","android.intent.extra.process_text","setresult","result_ok","result_canceled")
LIFECYCLE=("onCreate","onNewIntent","onActivityResult")
def main():
    OUT.mkdir(parents=True,exist_ok=True); APK_DIR.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(ZIP) as z: z.extractall(APK_DIR)
    report=["Focused public PROCESS_TEXT/lifecycle code dump (not auth or private executor paths)"]
    for apkpath in sorted(APK_DIR.rglob("*.apk")):
        try: _,dexes,_=AnalyzeAPK(str(apkpath))
        except Exception as e: report.append(f"\n{apkpath.name}: {e}"); continue
        for di,dex in enumerate(dexes):
            for cls in dex.get_classes():
                cn=cls.get_name()
                if not any(x in cn for x in ("TextProcessorActivity","MainActivity")): continue
                report.append(f"\n## {apkpath.name} dex{di+1} {cn}")
                for m in cls.get_methods():
                    code=m.get_code()
                    if not code: continue
                    ins=list(code.get_bc().get_instructions())
                    name=m.get_name()
                    outputs=[i.get_output() for i in ins]
                    hit=(name in LIFECYCLE or any(any(t in o.lower() for t in TOKENS) for o in outputs))
                    if not hit: continue
                    report.append(f"\n### {name}{m.get_descriptor()}")
                    for i in ins: report.append(f"  {i.get_name()} {i.get_output()}")
    report.append("\n\nCaveat: static instruction dumps alone cannot establish runtime behavior; aliases and other classes may route handling.")
    (OUT/"process_text_result_inspection.txt").write_text("\n".join(report),encoding="utf-8")
    print("\n".join(report[:50]))
if __name__=="__main__": main()
