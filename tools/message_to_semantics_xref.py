#!/usr/bin/env python3
"""Trace ChatGPT message models into Compose text semantics properties."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

ZIP = Path("work/ChatGPT_APK.zip")
EX = Path("work/extracted_semantics")
OUT = Path("analysis")
SPECIAL = {"Lq611;", "Ld611;", "Lf611;", "Lm611;", "Lsl3;", "Lqww;", "Lbqy;"}
TOKENS = ("Lq611;->a", "Lq611;->G", "Lq611;->C", "Lbqy;->", "Lqww;->q")
def main():
    EX.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        z.extractall(EX)
    out = ["Focused cross-reference trace: ChatGPT message model -> Compose text semantics"]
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
                    if cn in SPECIAL:
                        methods.append((cn, m, "special-class"))
                        continue
                    has_model = False
                    has_semantics = False
                    has_qww = False
                    for ins in code.get_bc().get_instructions():
                        line = ins.get_name() + " " + ins.get_output()
                        if "Lbqy;" in line:
                            has_model = True
                        if any(t in line for t in TOKENS if t.startswith("Lq611;")):
                            has_semantics = True
                        if "Lqww;->q(" in line:
                            has_qww = True
                    if has_model and has_semantics:
                        methods.append((cn, m, "message-model+semantics-key"))
                    elif has_qww:
                        methods.append((cn, m, "semantics-text-converter"))
            seen = set()
            for cn, m, reason in methods:
                key = (cn, m.get_name(), m.get_descriptor())
                if key in seen:
                    continue
                seen.add(key)
                insns = list(m.get_code().get_bc().get_instructions())
                out.append(f"\n## {apk.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()} [{reason}; {len(insns)} instructions]")
                for i, ins in enumerate(insns):
                    out.append(f"{i:04d}: {ins.get_name()} {ins.get_output()}")
    (OUT / "message_to_semantics_xref.txt").write_text("\n".join(out), encoding="utf-8")
    print("message-to-semantics cross-reference complete")
if __name__ == "__main__":
    main()
