#!/usr/bin/env python3
"""Trace Compose accessibility text normalization and final node-info setters."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

ZIP = Path("work/ChatGPT_APK.zip")
EX = Path("work/extracted_semantics")
OUT = Path("analysis")
def main():
    EX.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        z.extractall(EX)
    out = ["Compose accessibility final text path: Lnv2 helpers, Ljv2 node builder, setText callers"]
    for apk in sorted(EX.rglob("*.apk")):
        _, dexes, _ = AnalyzeAPK(str(apk))
        for di, dex in enumerate(dexes):
            for cls in dex.get_classes():
                cn = cls.get_name()
                for m in cls.get_methods():
                    code = m.get_code()
                    if not code:
                        continue
                    insns = list(code.get_bc().get_instructions())
                    lines = [i.get_name() + " " + i.get_output() for i in insns]
                    selected = cn in {"Lnv2;", "Ljv2;", "Lwr;"} or any(
                        "Lnv2;->P(" in line or "AccessibilityNodeInfo;->setText(" in line
                        for line in lines
                    )
                    if not selected:
                        continue
                    out.append(f"\n## {apk.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()} [{len(insns)} instructions]")
                    for i, ins in enumerate(insns):
                        out.append(f"{i:04d}: {ins.get_name()} {ins.get_output()}")
    (OUT / "compose_accessibility_final_text_path.txt").write_text("\n".join(out), encoding="utf-8")
    print("compose accessibility final text path complete")
if __name__ == "__main__":
    main()
