"""Detection feeds: download, normalise, sign/verify, cache.

Two ways to get feeds:
  1. The signed bundle published daily by this repo's GitHub Actions
     (bundle.json + bundle.json.sig on the `feeds-latest` release). Verified
     with the Ed25519 public key below before use.
  2. Directly from the original sources (fallback, or with --direct).

Sources (all public, see README for links):
  * Echap stalkerware indicators (STIX2)
  * MVT spyware indicators index -> each campaign's STIX2 file
  * MalwareBazaar recent APK hashes (needs a free abuse.ch Auth-Key)
"""
import base64
import datetime as dt
import json
import os
import re
import urllib.request

import yaml

BUNDLE_URL = "https://github.com/ogpoopdogg/scan/releases/download/feeds-latest/bundle.json"
SIG_URL = BUNDLE_URL + ".sig"
ECHAP_STIX = ("https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/"
              "master/generated/stalkerware.stix2")
MVT_INDEX = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
MB_API = "https://mb-api.abuse.ch/api/v1/"

# Ed25519 public key that signs bundle.json. It is injected at build time from the
# FEED_PUBLIC_KEY repository variable (written to feed_pubkey.txt), or can be set
# with the DROIDSCAN_FEED_PUBKEY environment variable. The private half exists
# only as the FEED_SIGNING_KEY GitHub Actions secret.
def _bundled_pubkey():
    p = os.path.join(os.path.dirname(__file__), "feed_pubkey.txt")
    try:
        with open(p) as fh:
            return fh.read().strip() or None
    except OSError:
        return None


FEED_PUBLIC_KEY_B64 = os.environ.get("DROIDSCAN_FEED_PUBKEY") or _bundled_pubkey() or "@@unset@@"

MAX_AGE_DAYS = 7
UA = "droidscan/0.1 (+https://github.com/ogpoopdogg/scan)"

_STIX_RE = re.compile(r"\[(?P<field>[\w:.\-]+)\s*=\s*'(?P<value>[^']+)'\]")
FIELD_MAP = {
    "app:id": "packages",
    "app:cert.sha1": "certs_sha1",
    "file:hashes.sha256": "sha256",
    "domain-name:value": "domains",
}


def home_dir():
    d = os.environ.get("DROIDSCAN_HOME") or os.path.join(os.path.expanduser("~"), ".droidscan")
    os.makedirs(d, exist_ok=True)
    return d


def _get(url, data=None, headers=None, timeout=60):
    h = {"User-Agent": UA}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def empty_bundle():
    return {"format": 1, "generated": None, "sources": [],
            "packages": {}, "certs_sha1": {}, "sha256": {}, "domains": {}}


def add_stix(bundle, stix: dict, source: str, default_type: str):
    """Merge a STIX2 bundle's indicators into our flat lookup tables."""
    names = {}
    # map indicator id -> malware name through relationship objects
    malware = {o["id"]: o.get("name", "") for o in stix.get("objects", []) if o.get("type") == "malware"}
    for o in stix.get("objects", []):
        if o.get("type") == "relationship" and o.get("relationship_type") == "indicates":
            names[o["source_ref"]] = malware.get(o["target_ref"], "")
    n = 0
    for o in stix.get("objects", []):
        if o.get("type") != "indicator":
            continue
        for m in _STIX_RE.finditer(o.get("pattern", "")):
            table = FIELD_MAP.get(m.group("field"))
            if not table:
                continue
            val = m.group("value").strip()
            val = val.upper() if table == "certs_sha1" else val.lower()
            bundle[table].setdefault(val, {"name": names.get(o["id"]) or o.get("name", "") or source,
                                           "type": default_type, "source": source})
            n += 1
    return n


def fetch_echap(bundle):
    stix = json.loads(_get(ECHAP_STIX))
    n = add_stix(bundle, stix, "Echap stalkerware-indicators", "stalkerware")
    bundle["sources"].append({"name": "Echap stalkerware-indicators", "url": ECHAP_STIX, "indicators": n})


def fetch_mvt(bundle, log=print):
    index = yaml.safe_load(_get(MVT_INDEX))
    for ind in index.get("indicators", []):
        if ind.get("type") != "github":
            continue
        g = ind["github"]
        url = f"https://raw.githubusercontent.com/{g['owner']}/{g['repo']}/{g['branch']}/{g['path']}"
        try:
            n = add_stix(bundle, json.loads(_get(url)), f"MVT: {ind.get('name', '')}", "spyware")
            bundle["sources"].append({"name": f"MVT: {ind.get('name', '')}", "url": url, "indicators": n})
        except Exception as e:  # one broken campaign file must not stop the rest
            log(f"  ! skipped {url}: {e}")


def fetch_malwarebazaar(bundle, auth_key, limit=1000):
    body = f"query=get_file_type&file_type=apk&limit={limit}".encode()
    data = json.loads(_get(MB_API, data=body, headers={
        "Auth-Key": auth_key, "Content-Type": "application/x-www-form-urlencoded"}))
    if data.get("query_status") != "ok":
        raise RuntimeError(f"MalwareBazaar: {data.get('query_status')}")
    n = 0
    for s in data.get("data", []):
        h = (s.get("sha256_hash") or "").lower()
        if h:
            bundle["sha256"].setdefault(h, {"name": s.get("signature") or "unknown family",
                                            "type": "malware", "source": "MalwareBazaar"})
            n += 1
    bundle["sources"].append({"name": "MalwareBazaar recent APKs", "url": MB_API, "indicators": n})


def build_bundle(auth_key=None, log=print):
    b = empty_bundle()
    log("Fetching Echap stalkerware indicators...")
    fetch_echap(b)
    log("Fetching MVT spyware indicators...")
    fetch_mvt(b, log)
    if auth_key:
        log("Fetching MalwareBazaar APK hashes...")
        try:
            fetch_malwarebazaar(b, auth_key)
        except Exception as e:
            log(f"  ! MalwareBazaar failed: {e}")
    else:
        log("  (no ABUSECH_AUTH_KEY set; skipping MalwareBazaar)")
    b["generated"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return b


def canonical_bytes(bundle) -> bytes:
    return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()


def sign(data: bytes, private_key_b64: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    return base64.b64encode(key.sign(data)).decode()


def verify(data: bytes, sig_b64: str, public_key_b64: str = None) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pk = public_key_b64 or FEED_PUBLIC_KEY_B64
    if pk.startswith("@@"):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pk)).verify(base64.b64decode(sig_b64), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def keygen():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()


class Feeds:
    """Loaded indicator tables with lookup helpers."""

    def __init__(self, bundle: dict, verified: bool, origin: str):
        self.bundle = bundle
        self.verified = verified
        self.origin = origin
        self.package_hits = bundle.get("packages", {})
        self.cert_hits = bundle.get("certs_sha1", {})
        self.hash_hits = bundle.get("sha256", {})
        self.domain_hits = bundle.get("domains", {})

    def age_days(self):
        g = self.bundle.get("generated")
        if not g:
            return None
        t = dt.datetime.strptime(g, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        return (dt.datetime.now(dt.timezone.utc) - t).days

    def domain_match(self, host: str):
        host = host.lower().rstrip(".")
        parts = host.split(".")
        for i in range(len(parts) - 1):
            hit = self.domain_hits.get(".".join(parts[i:]))
            if hit:
                return hit
        return None

    def summary(self):
        return (f"{len(self.package_hits)} packages, {len(self.cert_hits)} certificates, "
                f"{len(self.hash_hits)} file hashes, {len(self.domain_hits)} domains")


def _cache_paths():
    d = home_dir()
    return os.path.join(d, "bundle.json"), os.path.join(d, "bundle.json.sig"), os.path.join(d, "bundle.origin")


def update(direct=False, auth_key=None, log=print):
    """Refresh the local cache. Returns a Feeds object."""
    bpath, spath, opath = _cache_paths()
    if not direct:
        try:
            data = _get(BUNDLE_URL)
            sig = _get(SIG_URL).decode().strip()
            if verify(data, sig):
                with open(bpath, "wb") as f:
                    f.write(data)
                with open(spath, "w") as f:
                    f.write(sig)
                with open(opath, "w") as f:
                    f.write("signed")
                log("Downloaded signed feed bundle (signature OK).")
                return load()
            log("! Bundle signature did NOT verify; ignoring it and fetching sources directly.")
        except Exception as e:
            log(f"! Signed bundle unavailable ({e}); fetching sources directly.")
    b = build_bundle(auth_key=auth_key or os.environ.get("ABUSECH_AUTH_KEY"), log=log)
    with open(bpath, "wb") as f:
        f.write(canonical_bytes(b))
    if os.path.exists(spath):
        os.remove(spath)
    with open(opath, "w") as f:
        f.write("direct")
    return load()


def load():
    bpath, spath, opath = _cache_paths()
    if not os.path.exists(bpath):
        return None
    with open(bpath, "rb") as f:
        data = f.read()
    origin = open(opath).read().strip() if os.path.exists(opath) else "unknown"
    verified = False
    if os.path.exists(spath):
        verified = verify(data, open(spath).read().strip())
    return Feeds(json.loads(data), verified or origin == "direct", origin)
