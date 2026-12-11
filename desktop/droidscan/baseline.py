"""Remember what the phone looked like last time and flag what changed."""
import json
import os

from droidscan.feeds import home_dir
from droidscan.finding import Finding

WATCH = {
    "accessibility": ("high", "New Accessibility service"),
    "device_admins": ("high", "New device administrator"),
    "notification_listeners": ("medium", "New notification reader"),
    "can_install_apps": ("medium", "App newly allowed to install apps"),
    "sideloaded": ("medium", "New sideloaded app"),
}


def _path(serial):
    safe = "".join(c for c in (serial or "default") if c.isalnum() or c in "-_.")
    return os.path.join(home_dir(), f"baseline-{safe}.json")


def compare_and_save(serial, snapshot, save=True):
    path = _path(serial)
    findings = []
    if os.path.exists(path):
        with open(path) as fh:
            old = json.load(fh)
        for key, (sev, title) in WATCH.items():
            for item in sorted(set(snapshot.get(key, [])) - set(old.get(key, []))):
                findings.append(Finding(sev, "baseline.change", f"{title} since last scan: {item}",
                                        f"Last scan: {old.get('_time', '?')}", item))
        for item in sorted(set(snapshot.get("apps", {})) - set(old.get("apps", {}))):
            if item not in snapshot.get("sideloaded", []):
                findings.append(Finding("info", "baseline.change", f"New app since last scan: {item}",
                                        f"installer={snapshot['apps'][item]}", item))
        if snapshot.get("security_patch") and old.get("security_patch") and \
                snapshot["security_patch"] < old["security_patch"]:
            findings.append(Finding("high", "baseline.downgrade", "Security patch level went BACKWARDS",
                                    f"{old['security_patch']} -> {snapshot['security_patch']}. "
                                    "That only happens if older firmware was flashed.", "security_patch"))
        if old.get("fingerprint") and snapshot.get("fingerprint") != old.get("fingerprint"):
            findings.append(Finding("info", "baseline.firmware", "Firmware changed since last scan",
                                    f"{old['fingerprint']} -> {snapshot.get('fingerprint')}", "fingerprint"))
    else:
        findings.append(Finding("info", "baseline.first", "First scan of this phone saved as the baseline",
                                "Future scans will flag anything new compared with today.", path))
    if save:
        with open(path, "w") as fh:
            json.dump(snapshot, fh, indent=1, sort_keys=True)
    return findings
