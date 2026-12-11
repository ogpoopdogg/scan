import json
import os
import sys
import zipfile

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.dirname(HERE))

EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

STIX = {
    "type": "bundle", "id": "bundle--1",
    "objects": [
        {"type": "malware", "id": "malware--1", "name": "TestSpy"},
        {"type": "indicator", "id": "indicator--1", "pattern": "[app:id='com.evil.spy']"},
        {"type": "indicator", "id": "indicator--2", "pattern": "[domain-name:value='c2.evil.example']"},
        {"type": "indicator", "id": "indicator--3",
         "pattern": "[app:cert.sha1='aabbccddeeff00112233445566778899aabbccdd']"},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "indicates",
         "source_ref": "indicator--1", "target_ref": "malware--1"},
    ],
}


def make_apk(path, dex_payload=b""):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        z.writestr("classes.dex", b"dex\n035\x00" + dex_payload)
    return path


PM_ALL = """package:/system/app/Settings/Settings.apk=com.android.settings  installer=null
package:/data/app/~~a/com.whatsapp-1/base.apk=com.whatsapp  installer=com.android.vending
package:/data/app/~~b/com.evil.spy-1/base.apk=com.evil.spy  installer=com.google.android.packageinstaller
package:/data/app/~~c/com.sys.update-1/base.apk=com.sys.update  installer=com.google.android.packageinstaller
"""
PM_3 = "\n".join(PM_ALL.splitlines()[1:]) + "\n"

DUMPSYS_SPY = """Packages:
  Package [com.sys.update]
    runtime permissions:
      android.permission.READ_SMS: granted=true
      android.permission.RECORD_AUDIO: granted=true
      android.permission.ACCESS_FINE_LOCATION: granted=true
      android.permission.READ_CALL_LOG: granted=true
      android.permission.CAMERA: granted=false
"""


@pytest.fixture
def scenario(tmp_path, monkeypatch):
    apk = make_apk(tmp_path / "update.apk", EICAR.encode())
    scen = {
        "shell": {
            "getprop": "\n".join([
                "[ro.product.model]: [SM-S918B]",
                "[ro.build.fingerprint]: [samsung/dm3qxxx/dm3q:16/BP2A/S918BXXU9:user/release-keys]",
                "[ro.build.version.release]: [16]",
                "[ro.build.version.security_patch]: [2026-01-01]",
                "[ro.boot.verifiedbootstate]: [orange]",
                "[ro.boot.flash.locked]: [0]",
                "[ro.boot.warranty_bit]: [1]",
                "[ro.build.tags]: [release-keys]",
                "[ro.build.type]: [user]",
                "[ro.debuggable]: [0]",
                "[ro.secure]: [1]",
            ]) + "\n",
            "getenforce": "Enforcing\n",
            "pm list packages -f -i": PM_ALL,
            "pm list packages -3 -f -i": PM_3,
            "cmd package query-activities*": "com.whatsapp/.Main\ncom.evil.spy/.Main\n",
            "settings get secure enabled_accessibility_services": "com.sys.update/com.sys.update.Svc\n",
            "settings get secure enabled_notification_listeners": "null\n",
            "dumpsys device_policy": "Enabled Device Admins (User 0, provisioningState: 0):\n  com.sys.update/.Admin:\n    uid=10250\n  admin=ComponentInfo{com.sys.update/com.sys.update.Admin}\n",
            "appops query-op REQUEST_INSTALL_PACKAGES allow": "com.sys.update\n",
            "dumpsys package com.sys.update": DUMPSYS_SPY,
            "dumpsys package *": "",
            "settings get global http_proxy": "c2.evil.example:8080\n",
            "settings get global private_dns_mode": "off\n",
            "settings get global private_dns_specifier": "null\n",
            "settings get secure always_on_vpn_app": "null\n",
            "settings get global adb_wifi_enabled": "1\n",
            "settings get global adb_enabled": "1\n",
            "ps -A -o USER,PID,NAME": "USER PID NAME\nroot 1 init\nshell 4242 /data/local/tmp/frida-server\n",
            "ls -la /data/local/tmp 2>/dev/null": "total 8\ndrwxrwx--x 2 shell shell 4096 . \n-rwxr-xr-x 1 shell shell 100 frida-server\n",
            "pm path com.sys.update": "package:/data/app/~~c/com.sys.update-1/base.apk\n",
            "pm path com.evil.spy": "package:/data/app/~~b/com.evil.spy-1/base.apk\n",
            "ls *": "",
        },
        "files": {"/data/app/~~c/com.sys.update-1/base.apk": str(apk)},
    }
    sp = tmp_path / "scenario.json"
    sp.write_text(json.dumps(scen))
    monkeypatch.setenv("FAKE_ADB_SCENARIO", str(sp))
    monkeypatch.setenv("DROIDSCAN_ADB", os.path.join(HERE, "fake_adb.py"))
    monkeypatch.setenv("DROIDSCAN_HOME", str(tmp_path / "home"))
    return scen


@pytest.fixture
def feeds():
    from droidscan import feeds as fm
    b = fm.empty_bundle()
    fm.add_stix(b, STIX, "test feed", "stalkerware")
    b["generated"] = "2026-12-11T00:00:00Z"
    return fm.Feeds(b, True, "test")
