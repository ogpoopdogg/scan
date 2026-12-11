"""Running processes and leftover tooling visible to the adb shell user."""
from droidscan.finding import Finding

SUSPICIOUS_NAMES = {
    "frida-server": "Frida instrumentation server (lets someone hook apps)",
    "su": "root shell",
    "magiskd": "Magisk root daemon",
    "busybox": "BusyBox (common in root/exploit kits)",
}


def check_processes(adb):
    f = []
    ps = adb.shell("ps -A -o USER,PID,NAME")
    for line in ps.splitlines()[1:]:
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        user, pid, name = parts
        base = name.rsplit("/", 1)[-1]
        if name.startswith("/data/local/tmp/"):
            f.append(Finding("high", "process.tmp", f"Process running from /data/local/tmp: {name}",
                             f"user={user} pid={pid}. Exploit and root tools are often run from here.", name))
        elif base in SUSPICIOUS_NAMES:
            f.append(Finding("medium" if base != "su" else "high", "process.suspicious",
                             f"{SUSPICIOUS_NAMES[base]}: {name}", f"user={user} pid={pid}", name))
    listing = adb.shell("ls -la /data/local/tmp 2>/dev/null")
    files = [l for l in listing.splitlines()
             if l and not l.startswith("total") and not l.rstrip().endswith((" .", " .."))]
    if files:
        f.append(Finding("low", "files.data_local_tmp", f"{len(files)} item(s) in /data/local/tmp",
                         "Usually empty unless you use developer tools. Review: " +
                         "; ".join(l.split()[-1] for l in files[:15]), "/data/local/tmp"))
    return f
