#!/usr/bin/env python3
"""Extract AccessibilityNodeInfo wrapper and every Compose Text-key writer."""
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
    out = ["Accessibility text sink and Compose Text semantics key cross-reference"]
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
                    hits = []
                    for i, ins in enumerate(insns):
                        line = ins.get_name() + " " + ins.get_output()
                        if cn == "Lwr;" or "Lq611;->C " in line or "Lq611;->C," in line:
                            hits.append((i, line))
                    if not hits:
                        continue
                    out.append(f"\n## {apk.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()} [{len(insns)} instructions]")
                    for i, ins in enumerate(insns):
                        out.append(f"{i:04d}: {ins.get_name()} {ins.get_output()}")
    (OUT / "accessibility_text_sink_trace.txt").write_text("\n".join(out), encoding="utf-8")
    print("accessibility text sink trace complete")
if __name__ == "__main__":
    main()
