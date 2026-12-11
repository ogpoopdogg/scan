import html
import json
import os
import sys

from droidscan.finding import SEVERITIES, sev_rank

COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m", "info": "\033[37m"}
RESET = "\033[0m"


def _color_ok(stream):
    if os.environ.get("NO_COLOR"):
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape handling in Windows consoles
    return hasattr(stream, "isatty") and stream.isatty()


def counts(findings):
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f.severity] += 1
    return c


def print_text(findings, meta, min_sev="low", stream=sys.stdout):
    color = _color_ok(stream)
    shown = sorted((f for f in findings if sev_rank(f.severity) >= sev_rank(min_sev)),
                   key=lambda f: (-sev_rank(f.severity), f.check, f.title))
    w = stream.write
    w(f"\ndroidscan report: {meta.get('device', '?')}  ({meta.get('time')})\n")
    w(f"Feeds: {meta.get('feeds', 'none')}\n")
    w("-" * 72 + "\n")
    for f in shown:
        tag = f"[{f.severity.upper():6}]"
        if color:
            tag = COLORS[f.severity] + tag + RESET
        w(f"{tag} {f.title}\n")
        if f.detail:
            w(f"         {f.detail}\n")
        w(f"         ({f.check})\n")
    c = counts(findings)
    w("-" * 72 + "\n")
    w(f"high={c['high']} medium={c['medium']} low={c['low']} info={c['info']}\n")
    w("A clean result means nothing known was found, not that the phone is proven safe.\n")


def write_json(findings, meta, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"meta": meta, "findings": [f.to_dict() for f in findings]}, fh, indent=2)


def write_html(findings, meta, path):
    rows = []
    for f in sorted(findings, key=lambda f: (-sev_rank(f.severity), f.check)):
        rows.append(f"<tr class='{f.severity}'><td>{f.severity.upper()}</td><td>{html.escape(f.title)}</td>"
                    f"<td>{html.escape(f.detail)}</td><td><code>{html.escape(f.check)}</code></td></tr>")
    c = counts(findings)
    doc = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>droidscan report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;max-width:1100px}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #ddd;padding:.4rem;text-align:left;vertical-align:top}}
tr.high td:first-child{{color:#b00020;font-weight:700}}tr.medium td:first-child{{color:#b26a00;font-weight:700}}
tr.low td:first-child{{color:#00639b}}tr.info td:first-child{{color:#666}}</style></head><body>
<h1>droidscan report</h1><p>{html.escape(str(meta.get('device')))} &middot; {html.escape(str(meta.get('time')))}</p>
<p>Feeds: {html.escape(str(meta.get('feeds')))}</p>
<p><b>{c['high']}</b> high, <b>{c['medium']}</b> medium, <b>{c['low']}</b> low, {c['info']} info.
A clean result means nothing known was found, not that the phone is proven safe.</p>
<table><tr><th>Severity</th><th>Finding</th><th>Detail</th><th>Check</th></tr>{''.join(rows)}</table></body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
