"""Extract signing-certificate SHA-1 fingerprints from an APK, without Android tools.

Supports APK Signature Scheme v2/v3 (the APK Signing Block) and falls back to
v1 JAR signing (META-INF/*.RSA|DSA|EC PKCS#7). Only reads; never verifies
signatures cryptographically (Android already did that at install time).
"""
import hashlib
import struct
import zipfile

V2_ID = 0x7109871A
V3_ID = 0xF05368C0
V31_ID = 0x1B93AD61


def _eocd(data: bytes):
    i = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if i < 0:
        raise ValueError("not a zip")
    cd_offset = struct.unpack_from("<I", data, i + 16)[0]
    return cd_offset


def _signing_block(data: bytes):
    cd = _eocd(data)
    if data[cd - 16:cd] != b"APK Sig Block 42":
        return None
    size = struct.unpack_from("<Q", data, cd - 24)[0]
    start = cd - size - 8
    pairs = {}
    pos = start + 8
    end = cd - 24
    while pos < end:
        plen = struct.unpack_from("<Q", data, pos)[0]
        pid = struct.unpack_from("<I", data, pos + 8)[0]
        pairs[pid] = data[pos + 12: pos + 8 + plen]
        pos += 8 + plen
    return pairs


def _lp(buf, pos):
    n = struct.unpack_from("<I", buf, pos)[0]
    return buf[pos + 4: pos + 4 + n], pos + 4 + n


def _certs_from_v2v3(value: bytes):
    certs = []
    signers, _ = _lp(value, 0)
    p = 0
    while p < len(signers):
        signer, p = _lp(signers, p)
        signed_data, _ = _lp(signer, 0)
        _digests, q = _lp(signed_data, 0)
        cert_seq, _ = _lp(signed_data, q)
        c = 0
        while c < len(cert_seq):
            cert, c = _lp(cert_seq, c)
            certs.append(cert)
    return certs


def _certs_from_v1(path):
    from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
    out = []
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            u = n.upper()
            if u.startswith("META-INF/") and u.endswith((".RSA", ".DSA", ".EC")):
                for c in pkcs7.load_der_pkcs7_certificates(z.read(n)):
                    out.append(c.public_bytes(Encoding.DER))
    return out


def cert_sha1s(path) -> list:
    with open(path, "rb") as f:
        data = f.read()
    certs = []
    try:
        block = _signing_block(data)
        if block:
            for pid in (V31_ID, V3_ID, V2_ID):
                if pid in block:
                    certs = _certs_from_v2v3(block[pid])
                    if certs:
                        break
    except Exception:
        certs = []
    if not certs:
        try:
            certs = _certs_from_v1(path)
        except Exception:
            certs = []
    return sorted({hashlib.sha1(c).hexdigest().upper() for c in certs})
