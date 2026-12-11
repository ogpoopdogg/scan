"""Network-related settings that enable traffic interception or remote access."""
from droidscan.finding import Finding


def check_network(adb, feeds=None):
    f = []
    g = lambda ns, key: adb.shell(f"settings get {ns} {key}").strip()

    proxy = g("global", "http_proxy")
    if proxy and proxy not in ("null", ":0"):
        host = proxy.split(":")[0]
        hit = feeds.domain_match(host) if feeds else None
        f.append(Finding("high" if hit else "medium", "network.proxy", f"Global HTTP proxy set: {proxy}",
                         "All web traffic may be routed through this host." +
                         (f" It matches {hit['name']} in {hit['source']}." if hit else ""), "http_proxy"))

    mode = g("global", "private_dns_mode")
    spec = g("global", "private_dns_specifier")
    if mode == "hostname" and spec and spec != "null":
        hit = feeds.domain_match(spec) if feeds else None
        f.append(Finding("high" if hit else "info", "network.private_dns", f"Private DNS: {spec}",
                         (f"Matches {hit['name']} in {hit['source']}." if hit else
                          "All DNS lookups go to this provider. Make sure you chose it."), "private_dns_specifier"))
    elif mode in ("off",):
        f.append(Finding("low", "network.private_dns", "Private DNS is off",
                         "Consider Settings > Connections > More connection settings > Private DNS with a "
                         "filtering resolver such as dns.quad9.net.", "private_dns_mode"))

    vpn = g("secure", "always_on_vpn_app")
    if vpn and vpn != "null":
        f.append(Finding("medium", "network.always_on_vpn", f"Always-on VPN app: {vpn}",
                         "A VPN app sees all your traffic. Make sure you installed and trust it.", vpn))

    if g("global", "adb_wifi_enabled") == "1":
        f.append(Finding("medium", "network.adb_wifi", "Wireless debugging is on",
                         "Malware such as RatHat abuses Wireless debugging for shell access. "
                         "Turn it off in Developer options.", "adb_wifi_enabled"))
    if g("global", "adb_enabled") == "1":
        f.append(Finding("info", "network.adb", "USB debugging is on (needed for this scan)",
                         "Turn it off in Developer options when the scan is done.", "adb_enabled"))
    return f
