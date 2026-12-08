#!/usr/bin/env python3
"""Stolen-key scenarios, strictly one ProVerif process at a time.

To keep them tractable these runs drop the hostile third contact. Run under a
memory cap: systemd-run --user --scope -p MemoryMax=20G -p MemorySwapMax=0 python3 verify_leaks.py
"""
import subprocess, time

from verify import AUTH, MODEL, NAMES, PV, ROOT, SECRECY

QUERIES = SECRECY + AUTH
LEAKS = {"skB": "| out(c, sb)", "skA": "| out(c, sa)", "later": "| (phase 1; out(c, (sa, sb)))"}
# most informative first: (scenario, index into QUERIES)
ORDER = [("skB", 2), ("skB", 4), ("later", 0), ("later", 1), ("skB", 0), ("skA", 2), ("skB", 5), ("skA", 1), ("skB", 1), ("skA", 5)]
CONTACT = "| (!B(sb, SM, dummy, false)) "

if __name__ == "__main__":
    assert CONTACT in MODEL
    model = MODEL.replace(CONTACT, "")
    for tag, i in ORDER:
        f = ROOT / "proverif" / f"{tag}_{i + 1}.pv"
        f.write_text(model.replace("QUERIES", QUERIES[i]).replace("LEAK", LEAKS[tag]))
        t = time.time()
        try:
            r = subprocess.run(["prlimit", "--as=17179869184", str(PV), str(f)], capture_output=True, text=True, timeout=420).stdout
            res = " ".join(l for l in r.splitlines() if l.startswith("RESULT")) or "NO RESULT"
        except subprocess.TimeoutExpired:
            res = "TIMEOUT"
        print(f"{tag} | {NAMES[i]} | {res} | {time.time() - t:.0f}s", flush=True)
