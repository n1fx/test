#!/usr/bin/env python3
"""Trace conversation message renderer closures from the Compose screen root."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

ZIP = Path("work/ChatGPT_APK.zip")
EX = Path("work/extracted_semantics")
OUT = Path("analysis")
TARGETS = {"Lltt;", "Lott;", "Lhtt;", "Lntt;", "Litt;", "Ljp6;", "Lofv;", "Lmz9;", "Lz8v;"}
TOKENS = ("Lbqy;", "Lq611;->C", "Lq611;->a", "Lnv2;", "Lsl3;", "Lqvq;")
def main():
    EX.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        z.extractall(EX)
    out = ["Conversation renderer closure trace: screen root -> message list -> Compose text"]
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
                    lines = [ins.get_name() + " " + ins.get_output() for ins in insns]
                    selected = cn in TARGETS
                    if not selected:
                        selected = any("Lz8v;->g(" in x for x in lines) or (
                            any("Lbqy;" in x for x in lines) and
                            any(t in x for x in lines for t in TOKENS[1:])
                        )
                    if not selected:
                        continue
                    out.append(f"\n## {apk.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()} [{len(insns)} instructions]")
                    for i, ins in enumerate(insns):
                        out.append(f"{i:04d}: {ins.get_name()} {ins.get_output()}")
    (OUT / "conversation_renderer_trace.txt").write_text("\n".join(out), encoding="utf-8")
    print("conversation renderer trace complete")
if __name__ == "__main__":
    main()
