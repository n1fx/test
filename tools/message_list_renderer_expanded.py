#!/usr/bin/env python3
"""Expand the message-list renderer and trace callers of its composable entrypoints."""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

ZIP = Path("work/ChatGPT_APK.zip")
EX = Path("work/extracted_semantics")
OUT = Path("analysis")
TARGET_CLASS = "Ly1w0;"
TARGET_METHODS = ("Ly1w0;->w0(", "Ly1w0;->x0(")
def main():
    EX.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        z.extractall(EX)
    out = ["Expanded message-list renderer class and direct caller trace"]
    for apk in sorted(EX.rglob("*.apk")):
        _, dexes, _ = AnalyzeAPK(str(apk))
        for di, dex in enumerate(dexes):
            selected = []
            for cls in dex.get_classes():
                cn = cls.get_name()
                for m in cls.get_methods():
                    code = m.get_code()
                    if not code:
                        continue
                    insns = list(code.get_bc().get_instructions())
                    lines = [i.get_name() + " " + i.get_output() for i in insns]
                    if cn == TARGET_CLASS or any(any(t in line for t in TARGET_METHODS) for line in lines):
                        selected.append((cn, m, insns, "renderer-class" if cn == TARGET_CLASS else "renderer-caller"))
            seen = set()
            for cn, m, insns, reason in selected:
                key = (cn, m.get_name(), m.get_descriptor())
                if key in seen:
                    continue
                seen.add(key)
                out.append(f"\n## {apk.name} dex{di+1} {cn}->{m.get_name()}{m.get_descriptor()} [{reason}; {len(insns)} instructions]")
                for i, ins in enumerate(insns):
                    out.append(f"{i:04d}: {ins.get_name()} {ins.get_output()}")
    (OUT / "message_list_renderer_expanded.txt").write_text("\n".join(out), encoding="utf-8")
    print("message-list renderer expansion complete")
if __name__ == "__main__":
    main()
