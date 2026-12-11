"""Installed-app and special-access checks (no root needed).

Signals combined per app:
  * package name / signing cert matches a stalkerware or malware feed  -> high
  * installed outside Google Play / Galaxy Store (sideloaded)          -> low
  * no launcher icon (hidden app)                                       -> raises severity
  * many surveillance permissions granted                               -> raises severity
  * holds accessibility, device-admin or notification-listener access   -> raises severity
"""
import re

from droidscan.finding import Finding

TRUSTED_INSTALLERS = {
    "com.android.vending": "Google Play",
    "com.sec.android.app.samsungapps": "Galaxy Store",
}

SURVEILLANCE_PERMS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CONTACTS", "android.permission.READ_PHONE_STATE",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
}



def parse_pm_list(out: str) -> dict:
    """Parse `pm list packages -f -i` output -> {pkg: {"path":..., "installer":...}}."""
    apps = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        main, _, rest = line[len("package:"):].partition(" ")
        if "=" not in main:
            continue
        path, pkg = main.rsplit("=", 1)
        inst = re.search(r"installer=(\S+)", rest)
        apps[pkg] = {"path": path, "installer": inst.group(1) if inst else "null"}
    return apps


def parse_component_list(value: str) -> set:
    """settings values like 'pkg/.Cls:pkg2/pkg2.Cls' -> {'pkg','pkg2'}"""
    value = (value or "").strip()
    if not value or value == "null":
        return set()
    return {c.split("/")[0] for c in value.split(":") if "/" in c}


def parse_launchable(out: str) -> set:
    pkgs = set(re.findall(r"packageName=([\w.]+)", out))
    for line in out.splitlines():
        m = re.match(r"^\s*([\w.]+)/[\w.$]+\s*$", line)
        if m:
            pkgs.add(m.group(1))
    return pkgs


def parse_granted_perms(dumpsys: str) -> set:
    return set(re.findall(r"(android\.permission\.[A-Z_]+): granted=true", dumpsys))


def parse_device_admins(dumpsys: str) -> set:
    return set(re.findall(r"admin=ComponentInfo\{([\w.]+)/", dumpsys))


def parse_device_owner(dumpsys: str):
    m = re.search(r"Device Owner:.*?package=([\w.]+)", dumpsys, re.S)
    return m.group(1) if m else None


def check_apps(adb, feeds, skip_perms=False):
    f = []
    all_apps = parse_pm_list(adb.shell("pm list packages -f -i"))
    third = parse_pm_list(adb.shell("pm list packages -3 -f -i"))
    launchable = parse_launchable(adb.shell(
        "cmd package query-activities --brief -a android.intent.action.MAIN "
        "-c android.intent.category.LAUNCHER"))

    a11y = parse_component_list(adb.shell("settings get secure enabled_accessibility_services"))
    notif = parse_component_list(adb.shell("settings get secure enabled_notification_listeners"))
    dp = adb.shell("dumpsys device_policy")
    admins = parse_device_admins(dp)
    owner = parse_device_owner(dp)
    appops = adb.shell("appops query-op REQUEST_INSTALL_PACKAGES allow")
    installers_allowed = set(re.findall(r"Package:\s*([\w.]+)", appops))
    installers_allowed |= {l.strip() for l in appops.splitlines() if re.fullmatch(r"[\w.]+", l.strip())}

    f.append(Finding("info", "apps.inventory",
                     f"{len(all_apps)} packages installed, {len(third)} user-installed", ""))

    # 1) Feed matches on package name (all packages, not just user-installed)
    for pkg in all_apps:
        hit = feeds.package_hits.get(pkg)
        if hit:
            f.append(Finding("high", "apps.ioc_package", f"Known {hit['type']} package: {pkg}",
                             f"Matches '{hit['name']}' in {hit['source']}. Uninstall it and see "
                             "https://stopstalkerware.org/information-for-survivors/ before you do if "
                             "someone may be monitoring you.", pkg))

    # 2) Per user-installed app risk scoring
    for pkg, info in sorted(third.items()):
        reasons, score = [], 0
        store = TRUSTED_INSTALLERS.get(info["installer"])
        if not store:
            reasons.append(f"sideloaded (installer={info['installer']})")
            score += 1
        if launchable and pkg not in launchable:
            reasons.append("no launcher icon (hidden)")
            score += 2
        if pkg in a11y:
            reasons.append("accessibility service ON (can read screen and tap for you)")
            score += 2
        if pkg in admins:
            reasons.append("device administrator")
            score += 2
        if pkg in notif:
            reasons.append("reads all notifications")
            score += 1
        if pkg in installers_allowed:
            reasons.append("allowed to install other apps")
            score += 1
        if not skip_perms:
            perms = parse_granted_perms(adb.shell(f"dumpsys package {pkg}")) & SURVEILLANCE_PERMS
            if len(perms) >= 4:
                reasons.append(f"{len(perms)} surveillance permissions: " +
                               ", ".join(sorted(p.split('.')[-1] for p in perms)))
                score += 1 if store else 2
        if score >= 5:
            sev = "high"
        elif score >= 3:
            sev = "medium"
        elif score >= 1:
            sev = "low"
        else:
            continue
        f.append(Finding(sev, "apps.risk", f"{pkg}", "; ".join(reasons), pkg))

    if owner and owner in third:
        f.append(Finding("high", "apps.device_owner", f"Third-party device owner: {owner}",
                         "A device-owner app has full management control. Expected only on a work-managed phone.",
                         owner))

    snapshot = {
        "apps": {k: v["installer"] for k, v in third.items()},
        "accessibility": sorted(a11y), "notification_listeners": sorted(notif),
        "device_admins": sorted(admins), "device_owner": owner,
        "can_install_apps": sorted(installers_allowed),
        "sideloaded": sorted(k for k, v in third.items() if v["installer"] not in TRUSTED_INSTALLERS),
    }
    return f, snapshot
