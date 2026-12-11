"""Firmware and boot-integrity checks that work on an unrooted phone.

What this CAN see: Android system properties the OS exposes to the adb shell
user (patch level, verified-boot state, bootloader lock, build tags, SELinux).
What this CANNOT see: baseband/modem firmware internals, bootloader or TrustZone
code, or Knox attestation results. A compromised kernel could also lie about
these values; hardware-backed attestation (e.g. Play Integrity) is stronger.
"""
from datetime import date

from droidscan.finding import Finding

SU_PATHS = ["/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
            "/system/sbin/su", "/vendor/bin/su", "/data/local/su",
            "/data/local/bin/su", "/data/local/xbin/su"]


def _patch_age_days(patch: str, today: date):
    try:
        y, m, d = (int(x) for x in patch.split("-"))
        return (today - date(y, m, d)).days
    except Exception:
        return None


def check_firmware(adb, props=None, today=None):
    props = props if props is not None else adb.getprops()
    today = today or date.today()
    f = []
    model = props.get("ro.product.model", "?")
    f.append(Finding("info", "firmware.device", f"Device {model}",
                     f"fingerprint={props.get('ro.build.fingerprint', '?')}; "
                     f"build={props.get('ro.build.display.id', '?')}; "
                     f"Android {props.get('ro.build.version.release', '?')}",
                     "ro.build.fingerprint"))

    # Security patch level
    patch = props.get("ro.build.version.security_patch", "")
    age = _patch_age_days(patch, today)
    if age is None:
        f.append(Finding("medium", "firmware.patch_level", "Security patch level unreadable",
                         f"value={patch!r}", "ro.build.version.security_patch"))
    else:
        sev = "high" if age > 180 else "medium" if age > 90 else "info"
        f.append(Finding(sev, "firmware.patch_level",
                         f"Security patch {patch} ({age} days old)",
                         "Compare with Samsung's bulletin: https://security.samsungmobile.com/securityUpdate.smsb . "
                         "Install pending updates in Settings > Software update.",
                         "ro.build.version.security_patch"))

    # Verified boot (values documented by AOSP: green / yellow / orange)
    vbs = props.get("ro.boot.verifiedbootstate", "")
    if vbs == "green":
        f.append(Finding("info", "firmware.verified_boot", "Verified boot: green (locked, stock keys)",
                         "", "ro.boot.verifiedbootstate"))
    elif vbs == "yellow":
        f.append(Finding("medium", "firmware.verified_boot", "Verified boot: yellow (custom signing key)",
                         "The bootloader is locked but trusts a user-installed key. Unexpected on a stock Samsung.",
                         "ro.boot.verifiedbootstate"))
    elif vbs == "orange":
        f.append(Finding("high", "firmware.verified_boot", "Verified boot: orange (bootloader UNLOCKED)",
                         "The OS is not verified at boot. If you did not unlock it yourself, treat the phone as compromised.",
                         "ro.boot.verifiedbootstate"))
    else:
        f.append(Finding("low", "firmware.verified_boot", "Verified boot state not exposed",
                         f"value={vbs!r}", "ro.boot.verifiedbootstate"))

    if props.get("ro.boot.flash.locked") == "0":
        f.append(Finding("high", "firmware.bootloader", "Bootloader reports unlocked",
                         "ro.boot.flash.locked=0", "ro.boot.flash.locked"))

    # Samsung Knox warranty fuse. Not officially documented; best-effort only.
    wb = props.get("ro.boot.warranty_bit")
    if wb == "1":
        f.append(Finding("high", "firmware.knox", "Knox warranty bit appears tripped",
                         "Unofficial firmware was flashed at some point (best-effort reading of an undocumented property; "
                         "confirm in Download mode, which shows 'WARRANTY VOID').", "ro.boot.warranty_bit"))
    elif wb == "0":
        f.append(Finding("info", "firmware.knox", "Knox warranty bit appears intact",
                         "Best-effort reading of an undocumented property.", "ro.boot.warranty_bit"))

    tags = props.get("ro.build.tags", "")
    if tags and tags != "release-keys":
        f.append(Finding("high", "firmware.build_tags", f"Build signed with '{tags}'",
                         "Stock firmware uses release-keys; test-keys/dev-keys indicate a custom or tampered build.",
                         "ro.build.tags"))
    if props.get("ro.build.type", "user") != "user":
        f.append(Finding("high", "firmware.build_type", f"Build type '{props.get('ro.build.type')}'",
                         "Retail firmware is 'user'.", "ro.build.type"))
    if props.get("ro.debuggable") == "1":
        f.append(Finding("high", "firmware.debuggable", "System is debuggable (ro.debuggable=1)",
                         "Retail firmware sets 0.", "ro.debuggable"))
    if props.get("ro.secure") == "0":
        f.append(Finding("high", "firmware.secure", "ro.secure=0 (adb runs as root)", "", "ro.secure"))

    se = adb.shell("getenforce").strip()
    if se and se.lower() != "enforcing":
        f.append(Finding("high", "firmware.selinux", f"SELinux is {se}",
                         "Stock Android enforces SELinux.", "getenforce"))

    # Root indicators
    found = adb.shell("ls " + " ".join(SU_PATHS) + " 2>/dev/null").split()
    found = [p for p in found if p in SU_PATHS]
    if found:
        f.append(Finding("high", "firmware.root", "su binary present", ", ".join(found), "su"))
    return f
