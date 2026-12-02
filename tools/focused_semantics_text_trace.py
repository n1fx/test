#!/usr/bin/env python3
"""Extract complete Compose accessibility and ChatGPT response-rendering methods."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

ZIP = Path("work/ChatGPT_APK.zip")
EX = Path("work/extracted_semantics")
OUT = Path("analysis")
TARGETS = {
    "Lnv2;": {"G", "H", "j", "t", "<init>"},
    "Lz8v;": {"R", "g"},
    "Ly1w0;": {"w0"},
}
NEEDLES = ("Lnv2;->t(", "Lnv2;->H(", "Lz8v;->g(", "Lz8v;->R(", "Lbqy;->")
def main():
    EX.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        z.extractall(EX)
    out = ["Focused complete-method trace: Compose Semantics <-> ChatGPT response model"]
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
                if cn in TARGETS:
                    for m in cls.get_methods():
                        if m.get_name() in TARGETS[cn] and m.get_code():
                            methods.append((cn, m))
                else:
                    for m in cls.get_methods():
                        code = m.get_code()
                        if not code:
                            continue
                        # Include callers directly referencing the key bridge or response composables.
                        for ins in code.get_bc().get_instructions():
                            line = ins.get_name() + " " + ins.get_output()
                            if any(n in line for n in NEEDLES[:4]):
                                methods.append((cn, m))
                                break
            seen = set()
            for cn, m in methods:
                key = (cn, m.get_name(), m.get_descriptor())
                if key in seen:
                    continue
                seen.add(key)
                insns = list(m.get_code().get_bc().get_instructions())
                out.append(f"\n## {apk.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()} [{len(insns)} instructions]")
                for i, ins in enumerate(insns):
                    out.append(f"{i:04d}: {ins.get_name()} {ins.get_output()}")
    (OUT / "focused_semantics_text_trace.txt").write_text("\n".join(out), encoding="utf-8")
    print("focused semantics trace complete")
if __name__ == "__main__":
    main()
