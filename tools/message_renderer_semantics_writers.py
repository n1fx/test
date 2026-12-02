#!/usr/bin/env python3
"""Trace ChatGPT message rendering lambdas and Compose text semantics writers."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

ZIP = Path("work/ChatGPT_APK.zip")
EX = Path("work/extracted_semantics")
OUT = Path("analysis")
TARGETS = {"Lltt;", "Lott;", "Lhc8;", "Lptt;", "Lz8v;", "Lnv2;", "Lqww;", "Lsl3;"}
TOKENS = ("Lq611;->C", "Lq611;->G", "Lbqy;->", "Lsl3;->")
def main():
    EX.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        z.extractall(EX)
    out = ["ChatGPT message renderer -> Compose Semantics Text writer trace"]
    for apk in sorted(EX.rglob("*.apk")):
        try:
            _, dexes, _ = AnalyzeAPK(str(apk))
        except Exception as e:
            out.append(f"APK ERROR {apk}: {e}")
            continue
        for di, dex in enumerate(dexes):
            methods = []
            for cls in dex.get_classes():
                cn = cls.get_name()
                for m in cls.get_methods():
                    code = m.get_code()
                    if not code:
                        continue
                    insns = list(code.get_bc().get_instructions())
                    if cn in TARGETS:
                        methods.append((cn, m, insns, "target-renderer-or-bridge"))
                        continue
                    hits = []
                    for ins in insns:
                        line = ins.get_name() + " " + ins.get_output()
                        if any(t in line for t in TOKENS):
                            hits.append(line)
                    if hits:
                        methods.append((cn, m, insns, "refs: " + " | ".join(hits[:8])))
            seen = set()
            for cn, m, insns, reason in methods:
                key = (cn, m.get_name(), m.get_descriptor())
                if key in seen:
                    continue
                seen.add(key)
                out.append(f"\n## {apk.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()} [{reason}; {len(insns)} instructions]")
                for i, ins in enumerate(insns):
                    out.append(f"{i:04d}: {ins.get_name()} {ins.get_output()}")
    (OUT / "message_renderer_semantics_writers.txt").write_text("\n".join(out), encoding="utf-8")
    print("message renderer semantics writer trace complete")
if __name__ == "__main__":
    main()
