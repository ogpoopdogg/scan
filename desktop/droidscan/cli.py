"""droidscan command line. Run with no arguments for a guided full scan."""
import argparse
import datetime as dt
import os
import sys
import webbrowser

from droidscan import __version__, feeds as feedmod, report
from droidscan.adb import Adb, AdbError
from droidscan.baseline import compare_and_save
from droidscan.checks.apkscan import check_apks, load_yara, scan_apk_file
from droidscan.checks.apps import check_apps
from droidscan.checks.firmware import check_firmware
from droidscan.checks.network import check_network
from droidscan.checks.processes import check_processes
from droidscan.finding import Finding, sev_rank

GUIDE = """
Before scanning:
  1. On the phone: Settings > About phone > Software information > tap "Build number" 7 times.
  2. Settings > Developer options > turn on "USB debugging".
  3. Plug the phone in with a USB cable and tap "Allow" on the phone when it asks.
  4. Turn USB debugging off again when the scan is finished.
"""


def _log(msg):
    print(msg, file=sys.stderr, flush=True)


def get_feeds(args):
    fd = None
    if not args.offline:
        try:
            fd = feedmod.load()
            age = fd.age_days() if fd else None
            stale = age is None or age >= 1
            if stale or args.update_feeds:
                fd = feedmod.update(direct=args.direct_feeds, log=_log)
        except Exception as e:
            _log(f"! Feed update failed: {e}")
    if fd is None:
        fd = feedmod.load()
    return fd


def pick_device(adb, serial):
    devs = adb.devices()
    ready = [d for d, st in devs if st == "device"]
    unauth = [d for d, st in devs if st == "unauthorized"]
    if serial:
        return serial
    if not ready:
        if unauth:
            raise AdbError("Phone found but not authorised: unlock it and tap 'Allow' on the USB debugging prompt.")
        raise AdbError("No phone found. Check the cable and that USB debugging is on." + GUIDE)
    if len(ready) > 1:
        raise AdbError(f"Several devices connected ({', '.join(ready)}); choose one with --serial.")
    return ready[0]


def cmd_scan(args):
    adb = Adb()
    adb.serial = pick_device(adb, args.serial)
    findings = []
    fd = get_feeds(args)
    if fd is None:
        findings.append(Finding("medium", "feeds.missing", "No detection feeds loaded",
                                "Only behaviour checks ran. Connect to the internet and run again.", ""))
    else:
        age = fd.age_days()
        if age is not None and age > feedmod.MAX_AGE_DAYS:
            findings.append(Finding("medium", "feeds.stale", f"Detection feeds are {age} days old", "", ""))
        if not fd.verified:
            findings.append(Finding("medium", "feeds.unverified", "Feed bundle signature not verified", "", ""))

    _log("Reading firmware and boot state...")
    props = adb.getprops()
    findings += check_firmware(adb, props)
    _log("Checking installed apps and special access...")
    app_findings, snap = check_apps(adb, fd or feedmod.Feeds(feedmod.empty_bundle(), False, "none"),
                                    skip_perms=args.skip_perms)
    findings += app_findings
    _log("Checking network settings...")
    findings += check_network(adb, fd)
    _log("Checking processes...")
    findings += check_processes(adb)

    if not args.quick:
        targets = list(snap["apps"]) if args.all_apks else snap["sideloaded"]
        _log(f"Deep scan of {len(targets)} APK(s)...")
        findings += check_apks(adb, fd, targets, yara_dirs=args.rules or (), log=_log)

    if args.androidqf:
        from droidscan.checks.mvt_pass import run_mvt
        findings += run_mvt(args.androidqf, log=_log)

    snap["security_patch"] = props.get("ro.build.version.security_patch")
    snap["fingerprint"] = props.get("ro.build.fingerprint")
    snap["_time"] = dt.datetime.now().isoformat(timespec="seconds")
    if not args.no_baseline:
        findings += compare_and_save(adb.serial, snap)

    meta = {"tool": f"droidscan {__version__}", "device": f"{props.get('ro.product.model', '?')} ({adb.serial})",
            "time": snap["_time"], "feeds": (f"{fd.summary()}; generated {fd.bundle.get('generated')}; "
                                             f"{'signed' if fd.origin == 'signed' else fd.origin}") if fd else "none"}
    return finish(findings, meta, args)


def cmd_scan_apk(args):
    fd = get_feeds(args)
    rules = load_yara(args.rules or ())
    findings = []
    for p in args.files:
        findings += scan_apk_file(p, fd, rules)
    meta = {"tool": f"droidscan {__version__}", "device": "local APK files",
            "time": dt.datetime.now().isoformat(timespec="seconds"), "feeds": fd.summary() if fd else "none"}
    return finish(findings, meta, args)


def finish(findings, meta, args):
    report.print_text(findings, meta, args.min_severity)
    outdir = args.out or os.path.join(os.path.expanduser("~"), "droidscan-reports")
    os.makedirs(outdir, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    jp = os.path.join(outdir, f"report-{stamp}.json")
    hp = os.path.join(outdir, f"report-{stamp}.html")
    report.write_json(findings, meta, jp)
    report.write_html(findings, meta, hp)
    print(f"\nReports saved: {hp}\n               {jp}")
    if args.open_report:
        webbrowser.open("file:///" + hp.replace(os.sep, "/"))
    worst = max((sev_rank(f.severity) for f in findings), default=0)
    return 2 if worst >= 3 else 1 if worst == 2 else 0


def cmd_update(args):
    fd = feedmod.update(direct=args.direct_feeds, log=_log)
    print(f"Feeds: {fd.summary()} (generated {fd.bundle.get('generated')}, {fd.origin})")
    return 0


def cmd_build_bundle(args):
    import json
    b = feedmod.build_bundle(auth_key=os.environ.get("ABUSECH_AUTH_KEY"), log=_log)
    os.makedirs(args.out, exist_ok=True)
    data = feedmod.canonical_bytes(b)
    with open(os.path.join(args.out, "bundle.json"), "wb") as fh:
        fh.write(data)
    key = os.environ.get("FEED_SIGNING_KEY")
    if key:
        with open(os.path.join(args.out, "bundle.json.sig"), "w") as fh:
            fh.write(feedmod.sign(data, key))
        _log("Signed bundle.json")
    else:
        _log("! FEED_SIGNING_KEY not set; bundle is unsigned")
    print(json.dumps({k: len(b[k]) for k in ("packages", "certs_sha1", "sha256", "domains")}))
    return 0


def cmd_keygen(args):
    priv, pub = feedmod.keygen()
    print("Add these in GitHub > Settings > Secrets and variables > Actions:")
    print(f"  Secret   FEED_SIGNING_KEY = {priv}")
    print(f"  Variable FEED_PUBLIC_KEY  = {pub}")
    print("Then close this window. The private key is not saved anywhere.")
    return 0


def cmd_devices(args):
    for d, st in Adb().devices():
        print(f"{d}\t{st}")
    return 0


def cmd_install_app(args):
    """The one command that writes to the phone, and only when explicitly asked."""
    adb = Adb()
    adb.serial = pick_device(adb, args.serial)
    print(adb.run("install", "-r", args.apk))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="droidscan", description="Detection-only Android malware and backdoor scanner.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")

    def common(sp):
        sp.add_argument("--offline", action="store_true", help="do not download feeds")
        sp.add_argument("--update-feeds", action="store_true", help="force a feed refresh")
        sp.add_argument("--direct-feeds", action="store_true", help="fetch from original sources, not the signed bundle")
        sp.add_argument("--rules", action="append", help="extra folder of YARA rules (repeatable)")
        sp.add_argument("--min-severity", default="low", choices=["info", "low", "medium", "high"])
        sp.add_argument("--out", help="folder for HTML/JSON reports (default ~/droidscan-reports)")
        sp.add_argument("--open-report", action="store_true", help="open the HTML report when done")

    s = sub.add_parser("scan", help="scan the connected phone")
    common(s)
    s.add_argument("--serial", help="device serial if several are connected")
    s.add_argument("--quick", action="store_true", help="skip copying and scanning APK files")
    s.add_argument("--all-apks", action="store_true", help="deep-scan every user app, not just sideloaded ones")
    s.add_argument("--skip-perms", action="store_true", help="skip per-app permission checks (faster)")
    s.add_argument("--no-baseline", action="store_true", help="do not compare with or update the baseline")
    s.add_argument("--androidqf", metavar="DIR", help="also run MVT over an AndroidQF collection folder")
    s.set_defaults(func=cmd_scan)

    a = sub.add_parser("scan-apk", help="scan APK files on this computer")
    common(a)
    a.add_argument("files", nargs="+")
    a.set_defaults(func=cmd_scan_apk)

    u = sub.add_parser("update-feeds", help="download detection feeds")
    u.add_argument("--direct-feeds", action="store_true")
    u.set_defaults(func=cmd_update)

    b = sub.add_parser("build-bundle", help="(CI) build and sign the feed bundle")
    b.add_argument("--out", required=True)
    b.set_defaults(func=cmd_build_bundle)

    i = sub.add_parser("install-app", help="install the Scan phone app (scan.apk) over USB")
    i.add_argument("apk")
    i.add_argument("--serial")
    i.set_defaults(func=cmd_install_app)

    k = sub.add_parser("keygen", help="(one time) create the feed signing key pair")
    k.set_defaults(func=cmd_keygen)

    d = sub.add_parser("devices", help="list connected devices")
    d.set_defaults(func=cmd_devices)
    return p


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    interactive = not argv  # double-clicked .exe
    if interactive:
        print(f"droidscan {__version__}: detection-only scanner. It reads from your phone and changes nothing.")
        print(GUIDE)
        input("Press Enter when the phone is connected...")
        argv = ["scan", "--open-report"]
    args = build_parser().parse_args(argv)
    if not getattr(args, "func", None):
        build_parser().print_help()
        return 0
    try:
        rc = args.func(args)
    except AdbError as e:
        print(f"\nError: {e}", file=sys.stderr)
        rc = 3
    except KeyboardInterrupt:
        rc = 130
    if interactive:
        input("\nPress Enter to close...")
    return rc
