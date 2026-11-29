#!/usr/bin/env python3
"""Focused static inspection of Android PROCESS_TEXT result handling.

This script reports only lifecycle/result-related instructions for the app's
exported text-processing entry point and MainActivity. It does not inspect
private executor, grant, handshake, or authentication implementation.
"""
from pathlib import Path
import zipfile
from androguard.misc import AnalyzeAPK

APK_DIR = Path("work/extracted")
ZIP = Path("work/ChatGPT_APK.zip")
OUT = Path("analysis")
TARGET_NAMES = ("TextProcessorActivity", "MainActivity")
TOKENS = ("setResult", "finish", "getIntent", "onNewIntent", "onCreate",
          "PROCESS_TEXT", "EXTRA_PROCESS_TEXT", "RESULT_OK", "RESULT_CANCELED",
          "android.intent.extra.PROCESS_TEXT")

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    APK_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP) as z:
        z.extractall(APK_DIR)
    apks = sorted(APK_DIR.rglob("*.apk"))
    report = ["Focused PROCESS_TEXT / activity-result inspection"]
    for path in apks:
        try:
            a, dexes, analysis = AnalyzeAPK(str(path))
        except Exception as e:
            report.append(f"\nAPK {path.name}: analysis error: {e}")
            continue
        for dex_idx, dex in enumerate(dexes):
            for cls in dex.get_classes():
                cname = cls.get_name()
                if not any(n in cname for n in TARGET_NAMES):
                    continue
                report.append(f"\n## {path.name} dex{dex_idx+1} {cname}")
                for method in cls.get_methods():
                    code = method.get_code()
                    if code is None: continue
                    ins = list(code.get_bc().get_instructions())
                    name = method.get_name()
                    relevant = (name in ("onCreate", "onNewIntent", "onActivityResult")
                                or any(any(tok.lower() in i.get_output().lower()
                                           for tok in TOKENS) for i in ins))
                    if relevant:
                        report.append(f"\n### {name}{method.get_descriptor()}")
                        for i in ins:
                            out = i.get_output()
                            if any(tok.lower() in out.lower() for tok in TOKENS):
                                report.append(f"  {i.get_name()} {out}")
    report.append("\n\nNote: absence of matching instructions is not proof of absence;"
                  " aliases may target another class and code may be in split APKs.")
    (OUT / "process_text_result_inspection.txt").write_text("\n".join(report), encoding="utf-8")
    print("\n".join(report[:30]))
if __name__ == "__main__":
    main()
