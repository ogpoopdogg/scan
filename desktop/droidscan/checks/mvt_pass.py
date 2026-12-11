"""Optional forensic pass: run MVT over an AndroidQF collection.

AndroidQF (https://github.com/mvt-project/androidqf) collects a backup, a
bugreport and system logs from the phone. MVT then checks them against public
spyware indicators. MVT's docs describe this as the supported Android route.
"""
import glob
import json
import os
import shutil
import subprocess
import tempfile

from droidscan.finding import Finding


def run_mvt(androidqf_dir, iocs=(), log=print):
    out = tempfile.mkdtemp(prefix="droidscan-mvt-")
    args = ["check-androidqf", "--non-interactive", "--output", out]
    for i in iocs:
        args += ["--iocs", i]
    args.append(androidqf_dir)
    ran = False
    try:
        from mvt.android.cli import cli  # bundled in the Windows .exe when available
        log("Running MVT (bundled)...")
        try:
            cli.main(args=args, standalone_mode=False)
        except SystemExit:
            pass
        ran = True
    except ImportError:
        exe = shutil.which("mvt-android")
        if exe:
            log("Running mvt-android...")
            subprocess.run([exe, *args])
            ran = True
    if not ran:
        return [Finding("low", "mvt.unavailable", "MVT is not available",
                        "Install MVT (pip install mvt) or use the Windows release, which bundles it.", "")]
    findings = []
    for path in sorted(glob.glob(os.path.join(out, "*_detected.json"))):
        try:
            items = json.load(open(path, encoding="utf-8"))
        except Exception:
            continue
        module = os.path.basename(path).replace("_detected.json", "")
        for it in items if isinstance(items, list) else [items]:
            m = it.get("matched_indicator") if isinstance(it, dict) else None
            detail = json.dumps(m or it, default=str)[:400]
            findings.append(Finding("high", f"mvt.{module}", f"MVT indicator match in {module}", detail, module))
    if not findings:
        findings.append(Finding("info", "mvt.clean", "MVT found no indicator matches",
                                f"Full MVT results: {out}", out))
    return findings
