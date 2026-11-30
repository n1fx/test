#!/usr/bin/env python3
"""Static inspection of the ChatGPT Android APK release asset."""
from pathlib import Path
import hashlib, json, zipfile

ZIP = Path("work/ChatGPT_APK.zip")
OUT = Path("analysis")
EXPECTED_SIZE = 65134217
EXPECTED_SHA256 = "513131d742a8e724a1efbb030497390cdfe60234af468bfd2b3de08c6f10f6a5"
NEEDLES = (
    "mcp", "android-executor", "39801", "deviceexecutor",
    "localfunctionexecutor", "tool_call", "tool_result",
    "Mcp-Session-Id", "tools/list", "tools/call",
    "RmcpHttp2Server", "requiresLocalExecutor", "executorRegistrationId",
    "use_handle_rmcp", "x-codex-rmcp-grant", "RMCP provider disconnected",
    "noise_hybrid_ik_v1", "RMCP handshake grant rejected", "Missing Noise handshake",
    "android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE",
    "android.intent.action.PROCESS_TEXT", "android.intent.extra.PROCESS_TEXT",
    "android.intent.extra.TEXT", "getIntent", "onNewIntent",
    "HTTP/2 connection closed", "RMCP provider disconnected", "RmcpHttp2Server$Frame",
    "x-codex-rmcp-grant", "handshake grant", "noise", "rmcp server",
)

def write(name, data):
    (OUT / name).write_text(data, encoding="utf-8")

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    raw = ZIP.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit(f"Release asset mismatch: size={len(raw)} sha256={digest}")
    with zipfile.ZipFile(ZIP) as z:
        names = z.namelist()
        write("zip_contents.txt", "\n".join(names) + "\n")
        z.extractall("work/extracted")
    apk_paths = sorted(Path("work/extracted").rglob("*.apk"))
    if not apk_paths:
        raise SystemExit("No APK files found in release ZIP")
    from androguard.misc import AnalyzeAPK
    inventory = [f"ZIP size: {len(raw)}", f"ZIP SHA-256: {digest}", "APK files:"]
    manifests = []
    dex_lines = []
    method_lines = []
    disassembly = []
    full_target_methods = []
    server_reference_methods = []
    handshake_callers = []
    selected_class_dump = []
    feature_flag_class_dump = []
    feature_flag_xrefs = []
    flag_flow_methods = []
    flag_provider_methods = []
    zfz_methods = []
    voice_service_dump = []
    activity_component_lines = []
    service_component_lines = []
    service_match_diagnostics = []
    server_xref_candidates = []
    for apk_path in apk_paths:
        inventory.append(f"\n{apk_path} ({apk_path.stat().st_size} bytes)")
        try:
            a, dexes, analysis = AnalyzeAPK(str(apk_path))
            manifest = a.get_android_manifest_xml()
            manifest_activity_names = set()
            manifest_service_names = set()
            if manifest is not None:
                from lxml import etree
                manifest_text = etree.tostring(manifest, encoding='unicode', pretty_print=True)
                manifest_name = apk_path.stem + ".manifest.xml"
                write(manifest_name, manifest_text)
                manifests.append(manifest_name)
                package_name = a.get_package() or ""
                android_ns = "{http://schemas.android.com/apk/res/android}"
                for node in manifest.iter():
                    tag = node.tag.split("}")[-1]
                    if tag in ("activity", "activity-alias"):
                        name = node.get(android_ns + "name")
                        target = node.get(android_ns + "targetActivity")
                    elif tag == "service":
                        name = node.get(android_ns + "name")
                        target = None
                    else:
                        continue
                    for component in (name, target):
                        if not component:
                            continue
                        if component.startswith("."):
                            component = package_name + component
                        elif "." not in component:
                            component = package_name + "." + component
                        if tag == "service":
                            manifest_service_names.add(component)
                            service_component_lines.append(f"{apk_path.name}\\t{tag}\\t{component}")
                        else:
                            manifest_activity_names.add(component)
                            activity_component_lines.append(
                                f"{apk_path.name}\\t{tag}\\t{component}\\talias_target={target or ''}"
                            )
            for dex_index, dex in enumerate(dexes):
                strings = list(dex.get_strings())
                hits = [(s, [n for n in NEEDLES if n.lower() in s.lower()]) for s in strings]
                hits = [(s, n) for s, n in hits if n]
                for value, tags in hits:
                    dex_lines.append(f"{apk_path.name}\tclasses{dex_index+1}.dex\t{','.join(tags)}\t{value}")
                for cls in dex.get_classes():
                    clsdesc = cls.get_name()
                    rmcp_class_names = ("Lfwr0;", "Lb940;", "RmcpHttp2Server", "ExecutorEnrollment", "LocalFunctionExecutorImpl", "Lwfz;", "Lbc30;", "DeviceExecutor", "Lxb30;", "Lc0z0;", "Ls18;", "Ls5f0;", "Lqwx;")
                    rmcp_tokens = ("x-codex-rmcp-grant", "noise_hybrid_ik_v1", "RMCP handshake grant rejected", "Missing Noise handshake", "connection_protocol", "executor_registration_id", "HTTP/2 connection closed", "RMCP provider disconnected", "RmcpHttp2Server$Frame", "RmcpHttp2Server", "onFrame(Lcom/openai/feature/deviceexecutor/impl/RmcpHttp2Server$Frame;)V", "use_handle_rmcp", "requiresLocalExecutor")
                    class_has_rmcp_token = any(
                        any(token.lower() in ins.get_output().lower() for token in rmcp_tokens)
                        for cm in cls.get_methods() if cm.get_code() is not None
                        for ins in cm.get_code().get_bc().get_instructions()
                    )
                    if any(key in clsdesc for key in ("Lxfz;", "Lgh5;", "Lpf5;")):
                        feature_flag_class_dump.append(f"\n### FLAG_CLASS {apk_path.name} classes{dex_index+1}.dex {clsdesc}")
                        feature_flag_class_dump.append("FIELDS:")
                        feature_flag_class_dump.extend(f"  {field.get_name()} {field.get_descriptor()}" for field in cls.get_fields())
                        for flag_method in cls.get_methods():
                            flag_code = flag_method.get_code()
                            feature_flag_class_dump.append(f"\n## {flag_method.get_name()}{flag_method.get_descriptor()}")
                            if flag_code is not None:
                                feature_flag_class_dump.extend(f"  {i.get_name()} {i.get_output()}" for i in flag_code.get_bc().get_instructions())
                    intent_tokens = ("android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE",
                                     "android.intent.action.PROCESS_TEXT", "android.intent.extra.PROCESS_TEXT",
                                     "android.intent.extra.TEXT")
                    intent_methods = []
                    for cm in cls.get_methods():
                        ccode = cm.get_code()
                        if ccode is None:
                            continue
                        ins = list(ccode.get_bc().get_instructions())
                        desc = f"{cm.get_class_name()}->{cm.get_name()}{cm.get_descriptor()}"
                        if any(t.lower() in desc.lower() for t in ("onNewIntent", "getIntent")) or any(
                            any(t.lower() in i.get_output().lower() for t in intent_tokens) for i in ins
                        ):
                            intent_methods.append((cm, ins))
                    class_name_dotted = clsdesc.strip(";").lstrip("L").replace("/", ".")
                    is_manifest_activity = class_name_dotted in manifest_activity_names
                    is_manifest_service = class_name_dotted in manifest_service_names
                    is_target_voice_service = class_name_dotted in (
                        "com.openai.feature.assistant.impl.AssistantVoiceInteractionService",
                        "com.openai.feature.assistant.impl.AssistantVoiceInteractionSessionService",
                    )
                    if is_target_voice_service:
                        service_match_diagnostics.append(
                            f"DEX_TARGET_FOUND {apk_path.name} classes{dex_index+1}.dex {clsdesc}"
                        )
                    if any(x.lower() in clsdesc.lower() for x in rmcp_class_names) or class_has_rmcp_token or is_manifest_activity or is_manifest_service or is_target_voice_service or intent_methods:
                        selected_class_dump.append(f"\n### CLASS {apk_path.name} classes{dex_index+1}.dex {clsdesc}")
                        dump_methods = [(cm, list(cm.get_code().get_bc().get_instructions()) if cm.get_code() is not None else [])
                                        for cm in cls.get_methods()] if (is_manifest_activity or is_manifest_service or is_target_voice_service or any(x.lower() in clsdesc.lower() for x in rmcp_class_names) or class_has_rmcp_token) else intent_methods
                        for cm, ins in dump_methods:
                            if is_target_voice_service:
                                voice_service_dump.append(f"\\n### CLASS {apk_path.name} classes{dex_index+1}.dex {clsdesc}")
                                voice_service_dump.append(f"\\n## METHOD {cm.get_class_name()}->{cm.get_name()}{cm.get_descriptor()}")
                                voice_service_dump.extend(f"  {i.get_name()} {i.get_output()}" for i in ins)
                            selected_class_dump.append(f"\n## METHOD {cm.get_class_name()}->{cm.get_name()}{cm.get_descriptor()}")
                            selected_class_dump.extend(f"  {i.get_name()} {i.get_output()}" for i in ins)
                    for method in cls.get_methods():
                        code = method.get_code()
                        if code is not None:
                            provider_descriptor = f"{method.get_class_name()}->{method.get_name()}{method.get_descriptor()}"
                            if method.get_class_name() == "Lzfz;" or any("Lzfz;" in ins.get_output() for ins in code.get_bc().get_instructions()):\n                                zfz_methods.append(f"\n### {apk_path.name} classes{dex_index+1}.dex {provider_descriptor}")\n                                zfz_methods.extend(f"  {ins.get_name()} {ins.get_output()}" for ins in code.get_bc().get_instructions())\n                            if method.get_class_name() in ("Ln9s;", "Lyj30;"):
                                flag_provider_methods.append(f"\\n### {apk_path.name} classes{dex_index+1}.dex {provider_descriptor}")
                                flag_provider_methods.extend(f"  {ins.get_name()} {ins.get_output()}" for ins in code.get_bc().get_instructions())
                        if code is not None:
                            flow_ins = list(code.get_bc().get_instructions())
                            flow_descriptor = f"{method.get_class_name()}->{method.get_name()}{method.get_descriptor()}"
                            if method.get_class_name() == "Lzfz;" or any(
                                token in ins.get_output() for ins in flow_ins
                                for token in ("Lzfz;-><init>", "Lzfz;->invoke", "Lxfz;->g", "Lyj30;->F")
                            ):
                                flag_flow_methods.append(f"\\n### {apk_path.name} classes{dex_index+1}.dex {flow_descriptor}")
                                flag_flow_methods.extend(f"  {ins.get_name()} {ins.get_output()}" for ins in flow_ins)
                        if code is not None:
                            xref_ins = [i for i in code.get_bc().get_instructions()
                                        if any(k in i.get_output() for k in ("Lxfz;", "Lgh5;", "Lpf5;"))]
                            if xref_ins:
                                feature_flag_xrefs.append(f"\n### {apk_path.name} classes{dex_index+1}.dex {method.get_class_name()}->{method.get_name()}{method.get_descriptor()}")
                                feature_flag_xrefs.extend(f"  {i.get_name()} {i.get_output()}" for i in xref_ins)
                            if code is not None and any(k in i.get_output() for i in code.get_bc().get_instructions() for k in ("Lxfz;->g", "Lxfz;->h", "Lxfz;->i")):
                                feature_flag_xrefs.append("  [FULL_METHOD_BODY]")
                                feature_flag_xrefs.extend(f"  {i.get_name()} {i.get_output()}" for i in code.get_bc().get_instructions())
                        if code is None:
                            continue
                        insns = list(code.get_bc().get_instructions())
                        descriptor = f"{method.get_class_name()}->{method.get_name()}{method.get_descriptor()}"
                        server_refs = [ins.get_output() for ins in insns if "RmcpHttp2Server" in ins.get_output()]
                        launch_tokens = ("RmcpHttp2Server", "39801", "android-executor/mcp",
                                         "x-codex-rmcp-grant", "noise_hybrid_ik_v1")
                        candidate_hits = [ins for ins in insns if any(t.lower() in ins.get_output().lower() for t in launch_tokens)]
                        if candidate_hits:
                            server_xref_candidates.append(f"\\n### {apk_path.name} classes{dex_index+1}.dex {descriptor}")
                            server_xref_candidates.append(f"  HIT_COUNT={len(candidate_hits)} INSTRUCTION_COUNT={len(insns)}")
                            # Preserve the full candidate method for constructor,
                            # register flow, and lifecycle-call inspection.
                            server_xref_candidates.extend(f"  {ins.get_name()} {ins.get_output()}" for ins in insns)
                        handshake_refs = [ins.get_output() for ins in insns if "Ls5f0;->t(" in ins.get_output()]
                        if handshake_refs:
                            handshake_callers.append(f"\n### {apk_path.name} classes{dex_index+1}.dex {descriptor}")
                            handshake_callers.extend(f"  {ins.get_name()} {ins.get_output()}" for ins in insns)
                        if server_refs or "RmcpHttp2Server" in descriptor:
                            server_reference_methods.append(f"\n### {apk_path.name} classes{dex_index+1}.dex {descriptor}")
                            server_reference_methods.extend(f"  {ins.get_name()} {ins.get_output()}" for ins in insns)
                        matching = []
                        for ins in insns:
                            output = ins.get_output()
                            if any(n.lower() in output.lower() for n in NEEDLES):
                                matching.append((ins.get_name(), output))
                        descriptor = f"{method.get_class_name()}->{method.get_name()}{method.get_descriptor()}"
                        name_hit = any(n.lower() in descriptor.lower() for n in NEEDLES)
                        if matching or name_hit:
                            method_lines.append(f"{apk_path.name}\tclasses{dex_index+1}.dex\t{descriptor}\tmatched_instructions={len(matching)}")
                            disassembly.append(f"\n### {apk_path.name} classes{dex_index+1}.dex {descriptor}")
                            for op, output in matching:
                                disassembly.append(f"  {op} {output}")
                        target_tokens = ("39801", "android-executor", "Mcp-Session-Id", "executorRegistrationId", "x-codex-rmcp-grant", "noise_hybrid_ik_v1")
                        if any(t.lower() in descriptor.lower() for t in target_tokens) or any(t.lower() in ins.get_output().lower() for t in target_tokens for ins in insns):
                            full_target_methods.append(f"\n### {apk_path.name} classes{dex_index+1}.dex {descriptor}")
                            full_target_methods.extend(f"  {ins.get_name()} {ins.get_output()}" for ins in insns)
        except Exception as exc:
            inventory.append(f"ANALYSIS ERROR for {apk_path.name}: {type(exc).__name__}: {exc}")
    inventory.extend(["", "Voice service class diagnostics:"] + service_match_diagnostics)
    write("apk_inventory.txt", "\n".join(inventory) + "\n")
    write("manifest_index.txt", "\n".join(manifests) + "\n")
    write("service_components.txt", "\\n".join(sorted(set(service_component_lines))) + "\\n")
    write("activity_components.txt", "\n".join(sorted(set(activity_component_lines))) + "\n")
    write("mcp_executor_strings.txt", "\n".join(sorted(set(dex_lines))) + "\n")
    write("mcp_executor_methods_index.txt", "\n".join(sorted(set(method_lines))) + "\n")
    write("mcp_executor_methods_disassembly.txt", "\n".join(disassembly) + "\n")
    write("target_method_full.txt", "\n".join(full_target_methods) + "\n")
    write("selected_classes_full.txt", "\n".join(selected_class_dump) + "\n")
    write("feature_flag_classes.txt", "\n".join(feature_flag_class_dump) + "\n")
    write("feature_flag_xrefs.txt", "\n".join(feature_flag_xrefs) + "\n")
    write("flag_flow_methods.txt", "\n".join(flag_flow_methods) + "\n")
    write("flag_provider_methods.txt", "\n".join(flag_provider_methods) + "\n")
    write("zfz_xrefs.txt", "\n".join(zfz_methods) + "\n")
    write("server_reference_methods.txt", "\n".join(server_reference_methods) + "\n")
    write("handshake_callers.txt", "\n".join(handshake_callers) + "\n")
    write("server_xref_candidates.txt", "\n".join(server_xref_candidates) + "\n")
    print(f"Inspected {len(apk_paths)} APK(s); string hits={len(dex_lines)}; methods={len(method_lines)}")

if __name__ == "__main__":
    main()
