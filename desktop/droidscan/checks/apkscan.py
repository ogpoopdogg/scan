"""Deep scan: copy APKs to the computer and check them.

  * SHA-256 of every APK split against the feed hash list
  * signing-certificate SHA-1 against the feed certificate list (stalkerware
    authors often reuse signing keys even when the file changes)
  * YARA rules over the APK and every classes*.dex inside it
  * ClamAV (clamscan) if it is installed

APKs are copied into a temporary folder that is deleted afterwards.
"""
import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile

from droidscan import apksig
from droidscan.finding import Finding

RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "rules")


def load_yara(extra_dirs=()):
    try:
        import yara
    except ImportError:
        return None
    files = {}
    for d in [RULES_DIR, *extra_dirs]:
        if not os.path.isdir(d):
            continue
        for root, _, names in os.walk(d):
            for n in names:
                if n.endswith((".yar", ".yara")):
                    files[os.path.relpath(os.path.join(root, n), d).replace(os.sep, "_")] = os.path.join(root, n)
    return yara.compile(filepaths=files) if files else None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _yara_scan(rules, path):
    hits = set()
    for m in rules.match(path, timeout=60):
        hits.add(m.rule)
    try:
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.endswith(".dex") or n.startswith("lib/") and n.endswith(".so") or n.startswith("assets/"):
                    info = z.getinfo(n)
                    if info.file_size > 64 * 1024 * 1024:
                        continue
                    for m in rules.match(data=z.read(n), timeout=60):
                        hits.add(f"{m.rule} ({n})")
    except zipfile.BadZipFile:
        pass
    return sorted(hits)


def scan_apk_file(path, feeds, rules=None, clamscan=None, label=None):
    """Scan one local APK file. Returns list of Findings."""
    f = []
    label = label or os.path.basename(path)
    digest = sha256_file(path)
    if feeds:
        hit = feeds.hash_hits.get(digest)
        if hit:
            f.append(Finding("high", "apk.hash", f"Known malicious file: {label}",
                             f"SHA-256 {digest} = {hit['name']} ({hit['source']})", label))
        for c in apksig.cert_sha1s(path):
            hit = feeds.cert_hits.get(c)
            if hit:
                f.append(Finding("high", "apk.cert", f"Signed with a known {hit['type']} key: {label}",
                                 f"certificate SHA-1 {c} = {hit['name']} ({hit['source']})", label))
    if rules:
        for r in _yara_scan(rules, path):
            sev = "high" if r.startswith("ioc_") else "medium"
            f.append(Finding(sev, "apk.yara", f"YARA rule matched: {label}", r, label))
    if clamscan:
        p = subprocess.run([clamscan, "--no-summary", path], capture_output=True, text=True)
        if p.returncode == 1:
            f.append(Finding("high", "apk.clamav", f"ClamAV detection: {label}", p.stdout.strip(), label))
    return f


def check_apks(adb, feeds, packages, yara_dirs=(), keep_dir=None, log=print):
    rules = load_yara(yara_dirs)
    clam = shutil.which("clamscan")
    if rules is None:
        log("  (yara-python not available; skipping YARA)")
    out = []
    tmp = keep_dir or tempfile.mkdtemp(prefix="droidscan-")
    try:
        for i, pkg in enumerate(sorted(packages), 1):
            paths = [l.split(":", 1)[1].strip() for l in adb.shell(f"pm path {pkg}").splitlines()
                     if l.startswith("package:")]
            for j, remote in enumerate(paths):
                local = os.path.join(tmp, f"{pkg}-{j}.apk")
                try:
                    adb.pull(remote, local)
                except Exception as e:
                    out.append(Finding("low", "apk.pull", f"Could not copy {pkg}", str(e), pkg))
                    continue
                log(f"  [{i}/{len(packages)}] {pkg} ({os.path.basename(remote)})")
                out.extend(scan_apk_file(local, feeds, rules, clam, label=pkg))
    finally:
        if not keep_dir:
            shutil.rmtree(tmp, ignore_errors=True)
    return out
