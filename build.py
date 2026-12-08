#!/usr/bin/env python3
"""Draw the diagrams and render report.md to PDF. Run: python3 build.py"""
import html, json, markdown, pathlib, statistics, subprocess, sys, weasyprint

ROOT = pathlib.Path(__file__).resolve().parent
E = html.escape


def svg(w, h, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            'font-family="DejaVu Sans" font-size="11">'
            '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            '<path d="M0 0L10 5L0 10z" fill="#1d3557"/></marker></defs>' + body + '</svg>')


def text(x, y, s, extra='text-anchor="middle"'):
    return f'<text x="{x}" y="{y}" {extra}>{E(s)}</text>'


def box(x, y, w, h, title, sub="", fill="#eef3f8", dash=""):
    out = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="#1d3557" {dash}/>'
    out += text(x + w / 2, y + (18 if sub else h / 2 + 4), title, 'text-anchor="middle" font-weight="bold"')
    for i, line in enumerate(sub.split("|") if sub else []):
        out += text(x + w / 2, y + 34 + i * 14, line, 'text-anchor="middle" font-size="9.5"')
    return out


def line(x1, y1, x2, y2, dash="", both=False):
    start = 'marker-start="url(#a)"' if both else ""
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#1d3557" stroke-width="1.3" '
            f'marker-end="url(#a)" {start} {dash}/>')


def architecture():
    b = box(10, 105, 170, 80, "Peer A (trusted)", "static key s_A|pinned s_B|ICE + DTLS stack")
    b += box(520, 105, 170, 80, "Peer B (trusted)", "static key s_B|pinned s_A|ICE + DTLS stack")
    red = "#fbeaea"
    b += box(260, 10, 180, 55, "Signaling mailbox", "untrusted: routes by tag", red, 'stroke-dasharray="5 3"')
    b += box(260, 117, 180, 55, "STUN / TURN relay(s)", "untrusted for content", red, 'stroke-dasharray="5 3"')
    b += line(95, 105, 258, 40, both=True) + line(605, 105, 442, 40, both=True)
    b += text(150, 55, "Noise KK records") + text(550, 55, "Noise KK records")
    b += line(182, 145, 258, 145, 'stroke-dasharray="6 3"', True) + line(442, 145, 518, 145, 'stroke-dasharray="6 3"', True)
    b += '<path d="M95 185 C 200 245, 500 245, 605 185" fill="none" stroke="#2a7a3b" stroke-width="2"/>'
    b += text(350, 224, "direct path (preferred): DTLS end to end")
    b += text(350, 193, "dashed: relayed DTLS ciphertext")
    return svg(700, 250, b)


def sequence(actors, steps, width=700):
    xs = [70 + i * (width - 140) / (len(actors) - 1) for i in range(len(actors))]
    h = 55 + 34 * len(steps)
    b = ""
    for x, a in zip(xs, actors):
        b += box(x - 62, 5, 124, 26, a)
        b += f'<line x1="{x}" y1="31" x2="{x}" y2="{h - 5}" stroke="#999" stroke-dasharray="3 3"/>'
    for i, s in enumerate(steps):
        y = 62 + 34 * i
        if s[0] == "note":
            b += f'<rect x="20" y="{y - 17}" width="{width - 40}" height="23" rx="4" fill="#fff6da" stroke="#b08900"/>'
            b += text(width / 2, y - 1, s[1])
        else:
            frm, to, label = s
            b += line(xs[frm], y, xs[to], y)
            b += (f'<text x="{(xs[frm] + xs[to]) / 2}" y="{y - 5}" text-anchor="middle" '
                  f'fill="#000">{E(label)}</text>')
    return svg(width, h, b)


NORMAL = sequence(["Peer A", "Mailbox", "Peer B"], [
    ("note", "Before the call: A and B pinned each other's static keys (QR code or safety number)"),
    (0, 2, "M1: tag | e, es, ss {ts, policy} | mac1"),
    ("note", "B: check mac1, decrypt, check timestamp; user accepts the call"),
    (2, 0, "M2: e, ee, se {policy}"),
    ("note", "A: B is authenticated and fresh; effective policy = stricter of the two"),
    (0, 2, "R1: offer {fingerprint, tls-id, ICE ufrag/pwd, gen=0}"),
    (0, 2, "R2..: candidate {gen=0}  (trickle)"),
    ("note", "B: first valid record proves A is live; only now may B disclose addresses"),
    (2, 0, "answer {fingerprint, tls-id, ufrag/pwd} + candidates"),
    ("note", "ICE connectivity checks on direct and relay pairs in parallel (not via mailbox)"),
    (0, 2, "DTLS handshake; fingerprints must match the records"),
    (0, 2, "PathBind(I, n, fp_A, fp_B)  inside DTLS"),
    (2, 0, "PathBind(R, n, fp_A, fp_B)  inside DTLS"),
    ("note", "No media or data is sent or accepted (except PathBind) until the peer's PathBind verifies"),
])

RECOVERY = sequence(["Peer A", "Relay / network", "Peer B"], [
    ("note", "Connected on a direct pair"),
    (0, 1, "STUN consent check (about every 5 s)"),
    ("note", "No consent response for 30 s, or A's network interface changes"),
    (0, 1, "stop sending on that pair"),
    (0, 2, "offer {new ufrag/pwd, gen=1}  (existing Noise keys, via mailbox)"),
    (2, 0, "answer {gen=1} + candidates, including relay"),
    ("note", "Records and candidates with gen < 1 are now rejected"),
    (0, 2, "checks pass on a relay pair; DTLS association is kept"),
    ("note", "Same DTLS keys authenticate the new path; UI shows 'relayed'"),
    ("note", "If the Noise session state is lost: discard it and start again at M1"),
])

CSS = """
@page { size: A4; margin: 18mm 17mm 18mm 17mm;
        @bottom-center { content: counter(page) " / " counter(pages); font: 8pt "DejaVu Sans"; color: #666; } }
body { font: 9.6pt/1.45 "DejaVu Serif"; color: #1b1b1b; }
h1 { font: bold 17pt "DejaVu Sans"; color: #1d3557; margin: 0 0 8px; }
h2 { font: bold 12.5pt "DejaVu Sans"; color: #1d3557; border-bottom: 1px solid #1d3557; margin: 16px 0 7px; padding-bottom: 2px; }
h3 { font: bold 10.3pt "DejaVu Sans"; color: #1d3557; margin: 11px 0 4px; }
h2, h3 { break-after: avoid; }
p { margin: 5px 0; } li { margin: 2px 0; }
table { border-collapse: collapse; width: 100%; margin: 7px 0; font-size: 8.4pt; line-height: 1.3; }
th, td { border: 0.6pt solid #8a99ad; padding: 3px 5px; text-align: left; vertical-align: top; }
th { background: #e4ebf3; font-family: "DejaVu Sans"; }
tr { break-inside: avoid; } table { break-inside: avoid; }
code { font: 8.4pt "DejaVu Sans Mono"; }
pre { background: #f4f6f8; border: 0.6pt solid #c8d0da; padding: 6px 8px; break-inside: avoid; }
pre code { font-size: 7.9pt; }
.wm { position: fixed; top: 108mm; left: -14mm; width: 204mm; text-align: center; transform: rotate(-38deg); font: bold 27pt "DejaVu Sans"; color: rgba(29,53,87,0.08); white-space: nowrap; }
figure { margin: 9px 0; break-inside: avoid; text-align: center; }
figure img { width: 100%; }
figcaption { font: 8pt "DejaVu Sans"; color: #555; }
figure img.state { width: auto; max-width: 100%; max-height: 150mm; }
.eq { position: relative; text-align: center; margin: 6px 0; padding: 3px 34px; font-size: 9.4pt; background: #f4f6f8; break-inside: avoid; }
.eq span { position: absolute; right: 6px; color: #555; }
.toc { font: 8.4pt/1.34 "DejaVu Sans"; }
.toc ul { list-style: none; padding-left: 0; margin: 0; } .toc ul ul { padding-left: 16px; }
.toc a { color: #1b1b1b; text-decoration: none; }
.toc a::after { content: leader('.') target-counter(attr(href), page); color: #555; }
"""

def proverif_table():
    """Rows come straight from the ProVerif logs; nothing is typed by hand."""
    names = ["B's address stays secret", "A's address stays secret", "Late disclosure (B releases only after A took part)",
             "A's accepted answer came from B", "PathBind agreement at B", "PathBind agreement at A"]
    def verdict(line):
        if "is true" in line: return "**holds**"
        if "is false" in line: return "attack found"
        if "cannot be proved" in line: return "not proved"
        return "did not finish"
    cells = {}
    block = (ROOT / "verify.log").read_text().split("== ")[1]
    for line in block.splitlines()[1:]:
        n, rest = line.split(". ", 1)
        if int(n) <= 6: cells[("none", names[int(n) - 1])] = verdict(rest)
    for line in (ROOT / "verify_leaks.log").read_text().splitlines():
        parts = line.split(" | ")
        if len(parts) == 4: cells[(parts[0], parts[1])] = verdict(parts[2])
    rows = ["| Property | No key stolen | B's key stolen | A's key stolen | Both stolen afterwards |", "|---|---|---|---|---|"]
    for name in names:
        rows.append("| " + name + " | " + " | ".join(cells.get((k, name), "not run") for k in ("none", "skB", "skA", "later")) + " |")
    return "\n".join(rows)


if __name__ == "__main__":
    for name, data in (("architecture", architecture()), ("flow-normal", NORMAL), ("flow-recovery", RECOVERY)):
        (ROOT / f"{name}.svg").write_text(data)
    src = (ROOT / "report.md").read_text()
    res = json.loads((ROOT / "natlab_results.json").read_text())
    rows = ["| Measurement | Trials completed | Median | 95th percentile |", "|---|---|---|---|"]
    for label, data in (("Setup, cleartext offer/answer", res["setup_ms"]["plain"]), ("Setup, TetherICE with PathBind", res["setup_ms"]["tether"]),
                        ("Round trip, direct path", res["rtt_ms"]["direct"]), ("Round trip, relayed path", res["rtt_ms"]["relayed"])):
        xs = sorted(data)
        rows.append(f"| {label} | {len(xs)} | {statistics.median(xs):.1f} ms | {xs[int(0.95 * len(xs)) - 1]:.1f} ms |")
    diff = statistics.median(res["setup_ms"]["tether"]) - statistics.median(res["setup_ms"]["plain"])
    src = src.replace("SETUPTABLE", "\n".join(rows) + f"\n\nThe measured difference between the setup medians is **{diff:.0f} ms**, against 170 ms predicted by (11).")
    src = src.replace("PVTABLE", proverif_table())
    body = markdown.markdown(src, extensions=["tables", "fenced_code", "md_in_html", "toc"],
                             extension_configs={"toc": {"toc_depth": "2-3"}})
    subprocess.run([sys.executable, str(ROOT / "figures.py")], check=True)
    out = ROOT / "TetherICE-technical-report.pdf"
    weasyprint.HTML(string=f"<meta name='author' content='G Tarun Kumar'><style>{CSS}</style>{body}", base_url=str(ROOT)).write_pdf(out)
    print(out, out.stat().st_size, "bytes")
