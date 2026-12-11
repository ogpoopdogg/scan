"""Thin, read-only wrapper around the `adb` command-line tool.

Every command this module sends is a read (getprop, pm list, dumpsys,
settings get, ps, pull). Nothing here writes to the phone.
"""
import os
import shutil
import subprocess
import sys


class AdbError(RuntimeError):
    pass


def bundled_adb():
    """adb shipped inside the portable Windows .exe (PyInstaller unpacks to _MEIPASS)."""
    base = getattr(sys, "_MEIPASS", None)
    if not base:
        return None
    for name in ("adb.exe", "adb"):
        p = os.path.join(base, "platform-tools", name)
        if os.path.exists(p):
            return p
    return None


class Adb:
    def __init__(self, serial=None, adb_path=None, timeout=120):
        self.adb = adb_path or os.environ.get("DROIDSCAN_ADB") or bundled_adb() or shutil.which("adb")
        if not self.adb:
            raise AdbError(
                "adb was not found. Install Android platform-tools: "
                "https://developer.android.com/tools/releases/platform-tools"
            )
        self.serial = serial
        self.timeout = timeout

    def _base(self):
        cmd = [sys.executable, self.adb] if self.adb.endswith(".py") else [self.adb]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def run(self, *args, check=True):
        try:
            p = subprocess.run(self._base() + list(args), capture_output=True,
                               text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired as e:
            raise AdbError(f"adb timed out: {' '.join(args)}") from e
        if check and p.returncode != 0:
            raise AdbError(p.stderr.strip() or f"adb {' '.join(args)} failed")
        return p.stdout

    def shell(self, command: str, check=False) -> str:
        return self.run("shell", command, check=check)

    def devices(self):
        out = self.run("devices")
        devs = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                devs.append((parts[0], parts[1]))
        return devs

    def getprops(self) -> dict:
        props = {}
        for line in self.shell("getprop").splitlines():
            # format: [key]: [value]
            if line.startswith("[") and "]: [" in line:
                k, v = line[1:].split("]: [", 1)
                props[k] = v.rstrip("]")
        return props

    def pull(self, remote: str, local: str):
        self.run("pull", remote, local)
