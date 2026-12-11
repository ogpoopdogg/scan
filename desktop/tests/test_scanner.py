import datetime as dt
import hashlib
import json

from droidscan import apksig, feeds as fm
from droidscan.adb import Adb
from droidscan.checks.apkscan import check_apks, load_yara, scan_apk_file
from droidscan.checks.apps import check_apps, parse_pm_list
from droidscan.checks.firmware import check_firmware
from droidscan.checks.network import check_network
from droidscan.checks.processes import check_processes
from droidscan.baseline import compare_and_save
from tests.conftest import STIX, make_apk


def titles(fs, sev=None):
    return [f.title for f in fs if sev is None or f.severity == sev]


def test_stix_parsing_and_lookup(feeds):
    assert feeds.package_hits["com.evil.spy"]["name"] == "TestSpy"
    assert "AABBCCDDEEFF00112233445566778899AABBCCDD" in feeds.cert_hits
    assert feeds.domain_match("x.c2.evil.example")["source"] == "test feed"
    assert feeds.domain_match("example") is None


def test_sign_verify_roundtrip():
    priv, pub = fm.keygen()
    data = b'{"a":1}'
    sig = fm.sign(data, priv)
    assert fm.verify(data, sig, pub)
    assert not fm.verify(b'{"a":2}', sig, pub)


def test_pm_list_parsing():
    apps = parse_pm_list("package:/data/app/x==/base.apk=com.a.b  installer=com.android.vending\n")
    assert apps == {"com.a.b": {"path": "/data/app/x==/base.apk", "installer": "com.android.vending"}}


def test_firmware(scenario):
    fs = check_firmware(Adb(), today=dt.date(2026, 12, 11))
    high = titles(fs, "high")
    assert any("orange" in t for t in high)
    assert any("Knox" in t for t in high)
    assert any("Bootloader" in t for t in high)
    assert any("Security patch 2026-01-01" in t for t in high)


def test_apps(scenario, feeds):
    fs, snap = check_apps(Adb(), feeds)
    high = titles(fs, "high")
    assert "Known stalkerware package: com.evil.spy" in high
    assert "com.sys.update" in high  # hidden + a11y + admin + sideloaded + perms
    assert snap["sideloaded"] == ["com.evil.spy", "com.sys.update"]
    assert "com.whatsapp" not in " ".join(titles(fs))


def test_network_and_processes(scenario, feeds):
    adb = Adb()
    net = check_network(adb, feeds)
    assert any(f.check == "network.proxy" and f.severity == "high" for f in net)
    assert any(f.check == "network.adb_wifi" for f in net)
    ps = check_processes(adb)
    assert any(f.check == "process.tmp" for f in ps)


def test_deep_apk_scan(scenario, feeds):
    fs = check_apks(Adb(), feeds, ["com.sys.update", "com.evil.spy"], log=lambda *_: None)
    assert any(f.check == "apk.yara" and "ioc_eicar_test_file" in f.detail for f in fs)
    assert any(f.check == "apk.pull" for f in fs)  # com.evil.spy file not in scenario


def test_hash_match(tmp_path, feeds):
    p = make_apk(tmp_path / "x.apk", b"payload")
    feeds.hash_hits[hashlib.sha256(p.read_bytes()).hexdigest()] = {
        "name": "TestBanker", "type": "malware", "source": "unit"}
    fs = scan_apk_file(str(p), feeds, load_yara())
    assert any(f.check == "apk.hash" for f in fs)


def test_v1_cert_extraction(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID
    import zipfile
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    sig = (pkcs7.PKCS7SignatureBuilder().set_data(b"x").add_signer(cert, key, hashes.SHA256())
           .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]))
    p = tmp_path / "s.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("classes.dex", b"dex\n035\x00")
        z.writestr("META-INF/CERT.RSA", sig)
    want = hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    assert apksig.cert_sha1s(str(p)) == [want]


def test_baseline_detects_new_admin(tmp_path, monkeypatch):
    monkeypatch.setenv("DROIDSCAN_HOME", str(tmp_path))
    snap = {"apps": {"a": "com.android.vending"}, "device_admins": [], "accessibility": [],
            "notification_listeners": [], "can_install_apps": [], "sideloaded": [],
            "security_patch": "2026-11-01"}
    assert compare_and_save("S1", snap)[0].check == "baseline.first"
    snap2 = dict(snap, device_admins=["com.bad"], security_patch="2026-10-01")
    checks = {f.check for f in compare_and_save("S1", snap2)}
    assert {"baseline.change", "baseline.downgrade"} <= checks


def test_full_cli_scan(scenario, tmp_path, monkeypatch):
    from droidscan import cli
    b = fm.empty_bundle()
    fm.add_stix(b, STIX, "test feed", "stalkerware")
    b["generated"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    home = tmp_path / "home"
    home.mkdir()
    (home / "bundle.json").write_bytes(fm.canonical_bytes(b))
    (home / "bundle.origin").write_text("direct")
    out = tmp_path / "out"
    rc = cli.main(["scan", "--offline", "--out", str(out)])
    assert rc == 2
    js = json.loads(next(out.glob("*.json")).read_text())
    assert any(f["check"] == "apps.ioc_package" for f in js["findings"])
    assert next(out.glob("*.html")).read_text().startswith("<!DOCTYPE html>")
