#!/usr/bin/env python3
"""Charts from measured data (natlab_results.json), exact byte counts and stated models."""
import json, pathlib, statistics, subprocess

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = pathlib.Path(__file__).resolve().parent
plt.rcParams.update({"font.size": 9, "svg.fonttype": "path"})
TYPES = ["full-cone", "port-restricted", "symmetric"]
NAVY, RED, GREEN = "#1d3557", "#b23a48", "#2a7a3b"


def save(fig, name):
    fig.tight_layout()
    fig.savefig(ROOT / f"{name}.svg")
    plt.close(fig)


def matrix(res):
    fig, axes = plt.subplots(1, 2, figsize=(7, 3.2))
    n = res["trials_per_cell"]
    for ax, key, title in zip(axes, ("filtered", "unfiltered"),
                              ("NAT drops unsolicited input", "No input drop")):
        grid = [[res["matrix"][key][f"{a}|{b}"][0] / n * 100 for b in TYPES] for a in TYPES]
        ax.imshow(grid, vmin=0, vmax=100, cmap="RdYlGn")
        for i in range(3):
            for j in range(3):
                ax.text(j, i, f"{grid[i][j]:.0f}%", ha="center", va="center", fontweight="bold")
        ax.set_xticks(range(3), TYPES, rotation=20)
        ax.set_yticks(range(3), TYPES)
        ax.set_xlabel("NAT in front of B")
        ax.set_ylabel("NAT in front of A")
        ax.set_title(title, fontsize=9)
    save(fig, "chart-matrix")


def timing(res):
    fig, (a, b) = plt.subplots(1, 2, figsize=(7, 2.8))
    for data, label, color in ((res["setup_ms"]["plain"], "cleartext offer/answer", "#999999"),
                               (res["setup_ms"]["tether"], "TetherICE", NAVY)):
        xs = sorted(data)
        a.step(xs, [(i + 1) / len(xs) for i in range(len(xs))], label=label, color=color)
    a.set_xlabel("setup time (ms)")
    a.set_ylabel("fraction of trials")
    a.set_title("Time to a usable direct path (CDF)", fontsize=9)
    a.legend(fontsize=7)
    med = [statistics.median(res["rtt_ms"][k]) for k in ("direct", "relayed")]
    bars = b.bar(["direct", "relayed"], med, color=[GREEN, RED], width=0.55)
    b.bar_label(bars, fmt="%.1f ms")
    b.set_ylim(0, max(med) * 1.25)
    b.set_title("Median round-trip time in the lab", fontsize=9)
    save(fig, "chart-timing")


def cost():
    fig, ax = plt.subplots(figsize=(7, 2.6))
    ps = [i / 100 for i in range(101)]
    for r, color in ((0.1, GREEN), (1.0, NAVY), (2.5, RED)):
        ax.plot([p * 100 for p in ps], [p * 1000 * 2 * r * 3600 / 8 / 1000 for p in ps],
                label=f"{r} Mbit/s each way", color=color)
    ax.set_xlabel("share of call-hours that are relayed (%)")
    ax.set_ylabel("relay egress, GB\nper 1000 call-hours")
    ax.legend(fontsize=7)
    save(fig, "chart-cost")


def bytes_pie():
    fig, axes = plt.subplots(1, 2, figsize=(7, 2.9))
    for ax, title, parts in (
        (axes[0], "M1: 105 bytes + 16-byte tag", [("ephemeral key", 32), ("ciphertext of ts, policy", 41), ("AEAD tag", 16), ("mac1", 16)]),
        (axes[1], "M2: 68 bytes + 16-byte tag", [("ephemeral key", 32), ("ciphertext of policy", 20), ("AEAD tag", 16)]),
    ):
        ax.pie([v for _, v in parts], labels=[f"{k}\n{v} B" for k, v in parts],
               colors=["#1d3557", "#a8dadc", "#e9c46a", "#e76f51"], textprops={"fontsize": 7}, radius=0.82)
        ax.set_title(title, fontsize=9)
    save(fig, "chart-bytes")


STATE = r'''
digraph G { rankdir=TB; nodesep=0.3; ranksep=0.28; node [shape=box style="rounded,filled" fillcolor="#eef3f8" fontname="DejaVu Sans" fontsize=10]; edge [fontname="DejaVu Sans" fontsize=8];
 subgraph cluster_i { label="Initiator A"; fontname="DejaVu Sans"; fontsize=10;
  I0 [label="IDLE"]; I1 [label="WAIT_M2"]; I2 [label="SIGNALING\n(may disclose)"]; I3 [label="BINDING"]; I4 [label="OPEN"];
  I0->I1 [label="send M1"]; I1->I2 [label="valid M2"]; I2->I3 [label="DTLS up"]; I3->I4 [label="PathBind ok"]; I4->I4 [label="ICE restart (gen+1):\nDTLS kept"]; }
 subgraph cluster_r { label="Responder B"; fontname="DejaVu Sans"; fontsize=10;
  R0 [label="LISTEN"]; R1 [label="SENT_M2\n(disclosure locked)"]; R2 [label="SIGNALING\n(may disclose)"]; R3 [label="BINDING"]; R4 [label="OPEN"];
  R0->R1 [label="valid M1 and\nuser accepts"]; R1->R2 [label="first valid\noffer record"]; R2->R3 [label="DTLS up"]; R3->R4 [label="PathBind ok"]; R4->R4 [label="offer with gen+1:\nDTLS kept"]; }
 F [label="CLOSED\nclose DTLS and\nrelease ICE pairs" fillcolor="#fbeaea"];
 I1->F [label="timeout"]; R1->F [label="timeout"]; I3->F [label="mismatch / 10 s"]; R3->F [label="mismatch / 10 s"];
}
'''

if __name__ == "__main__":
    res = json.loads((ROOT / "natlab_results.json").read_text())
    matrix(res)
    timing(res)
    cost()
    bytes_pie()
    (ROOT / "state.svg").write_bytes(subprocess.run(["dot", "-Tsvg"], input=STATE.encode(), capture_output=True, check=True).stdout)
    s = res["setup_ms"]
    for k, v in s.items():
        xs = sorted(v)
        print(k, len(v), "median %.1f p95 %.1f" % (statistics.median(v), xs[int(.95 * len(xs)) - 1]))
    for k, v in res["rtt_ms"].items():
        print(k, len(v), "median %.1f" % statistics.median(v))
