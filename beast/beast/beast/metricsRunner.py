"""Optional hidden three-mode timing runner; detailed profiling stays off in workers."""
import base64
import contextlib
import datetime
import hashlib
import importlib
import json
import os
import struct
import importlib.metadata
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import traceback

MODES = (("instruction", "Instruction / coverage off", False, False),
         ("block", "Block execution / coverage off", True, False),
         ("block_cc", "Block execution / coverage on", True, True))
# Configuration only: never transfer an engine, process, loop history, or handles.
EMU_SETTINGS = (
    "maxCounter", "maxCoverageInstr", "arch", "debug", "enableCheckDivideByZero", "enableProcessProvenance",
    "breakOutOfLoops", "maxLoop", "useBreakLoop2", "loopBreakHotkey", "stagnantLoopLimit",
    "useBreakOutLifetimeLimit", "breakLoopLifetimeLimit", "maxMultiplier", "entryOffset",
    "codeCoverage", "timelessDebugging", "verbose", "timeless_debugging_stack",
    "codeCoverageStackAmt", "writeToTempFile", "StopExecutingAfterTraversed",
    "displayNonTraversedCC", "includeCallInCC", "includeJmpInCC", "excludeJmpCallCoverage",
    "showCCDebugInfo", "verboseCoverageLogging", "winVersion", "winSP", "hybridExecution", "executionDiagnostics",
    "saveBinaryArtifacts", "captureMemoryArtifacts", "verboseChildLogs", "verbose_exceptions",
    "threadTimeSlice", "enableClassificationEvents", "classificationEventsEnabled",
    "safeseh_enforce", "sehop_enforce", "runSigsBefore", "runSigsAfter",
    "clock_speed", "dxgiProfile", "apiTraceSettings",
)
UI_SETTINGS = ("emulation_verbose", "emulation_multiline", "bPrintEmulation", "emuSyscallCode",
               "shellEntry", "shellBit", "bit32", "print_style", "sharem_out_dir", "output_dir",
               "emuSyscallSelection")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _json_setting(value):
    if value is None or type(value) in (bool, int, float, str):
        return value
    if type(value) in (list, tuple):
        return [_json_setting(v) for v in value]
    if type(value) is dict and all(type(k) is str for k in value):
        return {k: _json_setting(v) for k, v in value.items()}
    raise TypeError("Not a configuration value")


def _settings(obj, names):
    result = {}
    for name in names:
        if hasattr(obj, name):
            result[name] = _json_setting(getattr(obj, name))
    return result


def _write_json(path, data):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)



def _fingerprint(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def _file_identity(path):
    path = Path(path).resolve()
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _runtime_identity(ui):
    """Inspect source/binary files outside the timed call; never load a helper DLL."""
    files = {"ui": _file_identity(ui.__file__), "metrics_runner": _file_identity(__file__)}
    for name in ("sharemu", "directChain", "sectionMemory", "peDiagnostics", "processExecution",
                 "parseconf", "helper.emuHelpers"):
        module = getattr(ui, name, None) or sys.modules.get("beast.beast." + name)
        path = getattr(module, "__file__", None)
        if path and Path(path).is_file():
            files[name] = _file_identity(path)
            if name == "directChain":
                native = Path(path).resolve().parent / "direct_chain_native"
                for binary in ("beast_chain_win32.dll", "beast_chain_win64.dll", "beast_chain_linux64.so"):
                    if (native / binary).is_file():
                        files[binary] = _file_identity(native / binary)
    packages = {}
    for name in ("unicorn", "capstone"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    return {"python": str(Path(sys.executable).resolve()), "python_version": sys.version,
            "host_bits": struct.calcsize("P") * 8, "packages": packages, "files": files}


def _verify_runtime(ui, expected):
    actual = _runtime_identity(ui)
    for key in ("python", "python_version", "host_bits", "packages"):
        if actual[key] != expected[key]:
            raise RuntimeError("Worker runtime differs from the parent: " + key)
    for name, item in expected["files"].items():
        if actual["files"].get(name) != item:
            raise RuntimeError("Worker source/helper file differs from the parent: " + name)
    return actual


def _verify_settings(ui, data, hybrid, coverage):
    expected = dict(data["emulation"], hybridExecution=hybrid, codeCoverage=coverage,
                    executionDiagnostics=False)
    groups = (("emulation", ui.em, expected), ("UI", ui, data["ui_settings"]),
              ("options", ui.emuObj, data["options"]),
              ("configuration", ui.Configuration(), data["configuration"]))
    for label, obj, values in groups:
        for name, value in values.items():
            if not hasattr(obj, name) or _json_setting(getattr(obj, name)) != value:
                raise RuntimeError("Worker setting was not restored: " + label + "." + name)
    return {"verified": True, "emulation": _settings(ui.em, EMU_SETTINGS),
            "measurement": "basic_timing",
            "requested_execution_diagnostics": data["emulation"].get("executionDiagnostics", False),
            "options": _settings(ui.emuObj, tuple(data["options"])),
            "ui": _settings(ui, UI_SETTINGS),
            "configuration_sha256": _fingerprint(data["configuration"])}


def _exception_details(exc):
    return {"type": type(exc).__name__, "message": str(exc),
            "traceback": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))}


def _payload(ui):
    if getattr(ui, "rawHex", False):
        raise ValueError("This runner requires a loaded PE executable or DLL.")
    if getattr(ui.em, "debug", False):
        raise ValueError("Leave the interactive instruction debugger before running this test.")
    source = str(getattr(ui, "fullPath", "") or "")
    if not source:
        raise ValueError("Load a PE before pressing j.")
    archive_bytes = getattr(ui, "unzippedPeBytes", None)
    if archive_bytes is None:
        image = Path(source).read_bytes()
    else:
        image = bytes(archive_bytes)
    if image[:2] != b"MZ":
        raise ValueError("The selected input is not a PE image.")
    module = ui.__name__
    if module == "__main__":
        raise ValueError("Start BEAST through its normal package launcher for metrics testing.")
    conf = ui.Configuration()
    config = {}
    for name, value in vars(conf).items():
        if name.startswith("_") or name in ("config", "args"):
            continue
        try:
            config[name] = _json_setting(value)
        except TypeError:
            continue
    options = {}
    for name, value in vars(ui.emuObj).items():
        try:
            options[name] = _json_setting(value)
        except TypeError:
            continue
    # Resolve the config exactly as Configuration.readConf does; never write it.
    conf_module = sys.modules[type(conf).__module__]
    conf_path = Path(conf_module.__file__).resolve().parent / str(conf.cfgFile)
    return {
        "ui_module": module, "ui_file": str(Path(ui.__file__).resolve()),
        "runtime": _runtime_identity(ui), "config_identity": _file_identity(conf_path),
        "sys_path": [os.path.abspath(p or os.getcwd()) for p in sys.path],
        "cwd": os.getcwd(), "source": source, "sha256": hashlib.sha256(image).hexdigest(),
        "archive_bytes": base64.b64encode(image).decode("ascii") if archive_bytes is not None else None,
        "selection": {name: getattr(ui, name, "") for name in
                      ("peName", "appName", "PE_path", "gName", "gDirectory", "filename", "unzippedPeName")},
        "config_file": str(conf_path), "configuration": config,
        "emulation": _settings(ui.em, EMU_SETTINGS), "options": options,
        "ui_settings": _settings(ui, UI_SETTINGS),
    }


def _initialize(ui, data, hybrid, coverage):
    """Call BEAST's existing startup functions in a newly imported process."""
    if Path(ui.__file__).resolve() != Path(data["ui_file"]).resolve():
        raise RuntimeError("The worker imported a different BEAST installation.")
    if _file_identity(data["config_file"]) != data["config_identity"]:
        raise RuntimeError("The config file changed since the batch started.")
    image = (base64.b64decode(data["archive_bytes"], validate=True)
             if data["archive_bytes"] is not None else Path(data["source"]).read_bytes())
    if hashlib.sha256(image).hexdigest() != data["sha256"]:
        raise RuntimeError("The selected input changed since the batch started.")
    for name, value in data["selection"].items():
        setattr(ui, name, _json_setting(value))
    ui.fullPath = data["source"]
    ui.rawHex = False
    ui.rawBin = False
    ui.unzippedPeBytes = image if data["archive_bytes"] is not None else None
    ui.conFile = data["config_file"]
    for name, value in data["ui_settings"].items():
        setattr(ui, name, _json_setting(value))
    ui.genPeInfo.bits = ui.bit32
    ui.st.peName = ui.appName
    ui.st.fullDir = ui.PE_path
    ui.st.fullPath = ui.fullPath
    if data["archive_bytes"] is None:
        ui.st.inMemoryPe = False
        ui.st.peBytes = None
        ui.st.archivePath = None
        ui.st.archiveMember = None
    proc = ui.emuSimVals.getProcessByPid(ui.emuSimVals.currentProcess)
    proc.setName(ui.appName if data["archive_bytes"] is not None else ui.peName)
    proc.setPath(ui.fullPath)
    parsedPE = ui.init2(ui.filename)
    ui.patt = ui.patterns()
    ui.newModule(ui.peName, ui.rawData2, ui.gName)
    ui.Extraction(parsedPE)
    ui.shHash = ui.shellHash()
    ui.sh = ui.shellcode(ui.rawData2)
    ui.IATs = ui.FoundIATs()
    ui.sBy = ui.DisassemblyBytes()
    ui.emuObj = ui.emulationOptions()
    ui.fRaw.giveSize(ui.rawData2)
    ui.Configuration().cfgFile = data["config_file"]
    ui.readConf()  # Reads configuration; does not enter the UI or save configuration.
    conf = ui.Configuration()
    for name, value in data["configuration"].items():
        setattr(conf, name, _json_setting(value))
    # Apply the current simulated-value choices before creating the guest filesystem.
    ui.SimFileSystem.InitializeFileSystem()
    for name, value in data["options"].items():
        setattr(ui.emuObj, name, _json_setting(value))
    for name, value in data["emulation"].items():
        setattr(ui.em, name, _json_setting(value))
    for name, value in data["ui_settings"].items():
        setattr(ui, name, _json_setting(value))
    ui.genPeInfo.bits = ui.bit32
    ui.em.hybridExecution = hybrid
    ui.em.codeCoverage = coverage
    # Worker-only override: never change the parent UI or the configuration file.
    # Set this before startEmuPE so its profiler and measured hooks are not installed.
    ui.em.executionDiagnostics = False


def _execute(ui, run_dir, data, hybrid, coverage):
    """The normal PE/report entry points, with a per-run result destination."""
    ui.logged_URLs.clear()
    ui.logged_DNS.clear()
    ui.em.finalResultsCoverage = {}
    ui.Extraction2()
    results = ui.createFinalResults()
    results.reportRoot = Path(run_dir)
    ui.em.finalResults = results
    ui.initDisassemblyByteArrays(ui.peDict[ui.n].data, 0)
    settings_audit = _verify_settings(ui, data, hybrid, coverage)
    started = time.perf_counter()
    cpu_started = time.process_time()
    error = None
    successful_exit = False
    try:
        ui.startEmuPE(ui.peDict[ui.n].data, True, ui.fullPath, ui.PE_path, ui.n, ui.sBy, ui.em)
    except SystemExit as exc:
        if exc.code is None or (isinstance(exc.code, int) and exc.code == 0):
            successful_exit = True
        else:
            error = _exception_details(exc)
    except Exception as exc:
        error = _exception_details(exc)
    execution_seconds = time.perf_counter() - started
    execution_cpu_seconds = time.process_time() - cpu_started
    report_started = time.perf_counter()
    report_error = None
    paths = {}
    try:
        ui.emulation_txt_out(ui.hookAPIs.loggedList, ui.hookAPIs.logged_syscalls)
        if ui.bPrintEmulation:
            ui.printLoggedUrls()
            ui.printDnsLog()
        paths = {k: str(v) for k, v in ui.collectFinalResults(results).save().items()}
    except Exception as exc:
        report_error = _exception_details(exc)
    return {
        "execution_seconds": execution_seconds,
        "execution_cpu_seconds": execution_cpu_seconds,
        "report_seconds": time.perf_counter() - report_started,
        "status": "error" if error is not None or report_error is not None else "completed",
        "error": (error["type"] + ": " + error["message"]) if error else None,
        "report_error": (report_error["type"] + ": " + report_error["message"]) if report_error else None,
        "execution_exception": error, "report_exception": report_error,
        "successful_system_exit": successful_exit, "settings_audit": settings_audit,
        "final_instruction_count": getattr(ui.sharemu, "programCounter", None),
        "termination_flags": {n: getattr(ui.sharemu, n, None) for n in ("stopProcess", "stopProcessCC", "bad_instruct")},
        "reports": paths,
        "console_sha256": hashlib.sha256(bytes(getattr(ui.em, "conout", b""))).hexdigest(),
    }


def _worker():
    data = json.load(sys.stdin)
    # The payload stays on this pipe; archive contents and config secrets are not saved.
    sys.path[:] = data["sys_path"]
    os.chdir(data["cwd"])
    run_dir = Path(data["run_dir"])
    mode, label, hybrid, coverage = MODES[data["mode_index"]]
    row = {"mode": mode, "label": label, "pid": os.getpid(), "hybrid": hybrid,
           "coverage": coverage, "sample_sha256": data["sha256"], "status": "error"}
    try:
        ui = importlib.import_module(data["ui_module"])
        setup_start = time.perf_counter()
        _initialize(ui, data, hybrid, coverage)
        row["initialization_seconds"] = time.perf_counter() - setup_start
        row["runtime"] = _verify_runtime(ui, data["runtime"])
        row["settings"] = _settings(ui.em, EMU_SETTINGS)
        print("* Starting " + label, flush=True)
        row.update(_execute(ui, run_dir, data, hybrid, coverage))
    except KeyboardInterrupt:
        row["status"] = "cancelled"
    except BaseException as exc:
        row["error"] = f"{type(exc).__name__}: {exc}"
        (run_dir / "worker_error.txt").write_text(traceback.format_exc(), encoding="utf-8")
    _write_json(run_dir / "run.json", row)
    print("* Finished " + label + ": " + row["status"], flush=True)
    return 0 if row["status"] == "completed" else 130 if row["status"] == "cancelled" else 1


def _parse_transcript(path):
    metrics = {"primary_seconds": None, "pe_total_seconds": None, "replay_seconds": None,
               "primary_instruction_count": None, "reported_final_instruction_count": None}
    patterns = (
        ("primary_seconds", r"Primary execution \(coverage (?:on|off)\): ([0-9.]+) s", float),
        ("pe_total_seconds", r"[Tt]otal PE time: ([0-9.]+) s", float),
        ("replay_seconds", r"Coverage replay \(including queue preparation\): ([0-9.]+) s", float),
        ("primary_instruction_count", r"Restarting emulation - CPU counter: (\d+)", int),
        ("reported_final_instruction_count", r"\[\*\] CPU counter: (\d+)", int),
    )
    with Path(path).open(encoding="utf-8", errors="replace") as f:
        for line in f:
            line = ANSI.sub("", line)
            for name, pattern, cast in patterns:
                found = re.search(pattern, line)
                if found:
                    metrics[name] = cast(found.group(1))
    return metrics


def _summary(rows, session, source):
    lines = ["* Metrics comparison: " + source,
             "* Basic timing; detailed execution profiling is disabled in the test workers.",
             "* Mode                              Elapsed          CPU     Instructions     Status"]
    baseline = next((r for r in rows if r["mode"] == "instruction" and r["status"] == "completed"), None)
    for row in rows:
        def seconds(name):
            value = row.get(name)
            return f"{value:.3f} s" if isinstance(value, (int, float)) else "not reported"
        count = row.get("primary_instruction_count")
        lines.append(f"* {row['label']:<34} {seconds('execution_seconds'):>10} {seconds('execution_cpu_seconds'):>12} "
                     f"{str(count) if count is not None else 'not reported':>14}   {row['status']}")
        lines.append(f"*   settings verified: {row.get('settings_audit', {}).get('verified', False)}.")
        if row.get("error"):
            lines.append("*   Execution: " + row["error"])
        if row.get("report_error"):
            lines.append("*   Reporting: " + row["report_error"])
        comparable = (baseline and row is not baseline and row["status"] == "completed")
        if comparable and not row.get("coverage"):
            if (row.get("final_instruction_count") != baseline.get("final_instruction_count") or
                    row.get("console_sha256") != baseline.get("console_sha256")):
                comparable = False
                lines.append("*   Results differ from instruction mode; speed comparison withheld.")
        if comparable:
            for field, label in (("primary_seconds", "primary"), ("execution_seconds", "elapsed")):
                before, after = baseline.get(field), row.get(field)
                if before and after is not None and after > 0:
                    row[field + "_reduction_pct"] = 100 * (before - after) / before
                    if field == "execution_seconds":
                        lines.append(f"*   {label}: {before / after:.3f}x instruction speed; "
                                     f"{abs(100 * (after - before) / before):.1f}% {'less' if after <= before else 'more'} time.")
    lines.extend(("* Elapsed and CPU time measure the existing PE execution call, including its setup and coverage replay.",
                  "* Worker startup and final report saving are outside these timers. Existing phase times remain in JSON when available.",
                  "* Coverage on does additional work. Results are one run per mode, not a statistical benchmark.",
                  "* Reports: " + str(session)))
    return "\n".join(lines) + "\n"


def runMetricsTests(ui):
    """Hidden menu entry: fresh interpreter per mode; never mutate the parent UI."""
    try:
        if not Path(__file__).is_file():
            print("* Metrics testing helper has been removed.")
            return None
        data = _payload(ui)
        root = Path(ui.BeastResults.findReportRoot()) / ui.BeastResults.safeAppName(data["source"]) / "metrics"
        root.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_")
        session = Path(tempfile.mkdtemp(prefix=stamp, dir=root))
    except Exception as exc:
        print("* Metrics test could not start: " + str(exc))
        return None
    rows = []
    cancelled = False
    print("* Metrics test: three sequential runs in fresh Python processes.")
    print("* Reports: " + str(session), flush=True)
    print("* Basic timing only: detailed execution profiling is off for all three tests.", flush=True)
    print("* Your saved configuration and normal-run settings are unchanged.", flush=True)
    for index, (mode, label, hybrid, coverage) in enumerate(MODES):
        run_dir = session / f"{index + 1:02d}_{mode}"
        run_dir.mkdir()
        payload = dict(data, mode_index=index, run_dir=str(run_dir))
        transcript = run_dir / "console.txt"
        print(f"\n* Test {index + 1}/3: {label}", flush=True)
        started = time.perf_counter()
        process = None
        row = {"mode": mode, "label": label, "coverage": coverage, "hybrid": hybrid, "status": "error"}
        try:
            env = dict(os.environ, PYTHONIOENCODING="utf-8:backslashreplace", PYTHONUNBUFFERED="1")
            kwargs = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
            process = subprocess.Popen([sys.executable, "-u", str(Path(__file__).resolve()), "--worker"],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, encoding="utf-8", errors="backslashreplace", env=env, **kwargs)
            row["pid"] = process.pid
            process.stdin.write(json.dumps(payload, ensure_ascii=True))
            process.stdin.close()
            with transcript.open("w", encoding="utf-8") as output:
                output.write(f"* Test {index + 1}/3: {label}\n")
                for line in process.stdout:
                    output.write(line)
                    sys.stdout.write(line)
                    sys.stdout.flush()
            return_code = process.wait()
            if (run_dir / "run.json").is_file():
                row = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            if return_code != 0:
                if row.get("status") != "cancelled":
                    row["status"] = "error"
                if not row.get("error"):
                    row["error"] = f"Worker exited with code {return_code}; see console.txt."
            if row.get("status") == "cancelled":
                cancelled = True
        except KeyboardInterrupt:
            cancelled = True
            row["status"] = "cancelled"
            print("\n* Metrics batch cancelled; completed reports are retained.")
        except Exception as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"
            print("* Metrics run failed: " + row["error"])
        finally:
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                if process.stdout is not None:
                    process.stdout.close()
                if process.stdin is not None and not process.stdin.closed:
                    process.stdin.close()
            row["worker_wall_seconds"] = time.perf_counter() - started
            row["transcript"] = str(transcript)
            if transcript.exists():
                row.update(_parse_transcript(transcript))
            if not coverage:
                row["replay_seconds"] = 0.0
            _write_json(run_dir / "run.json", row)
            rows.append(row)
        if cancelled:
            break
    text = _summary(rows, session, data["source"])
    (session / "summary.txt").write_text(text, encoding="utf-8")
    _write_json(session / "summary.json", {"source": data["source"], "sha256": data["sha256"],
                                          "cancelled": cancelled, "runs": rows})
    print("\n" + text, end="", flush=True)
    return session


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        sys.exit("Use the hidden j key in BEAST's emulation submenu.")
    sys.exit(_worker())
