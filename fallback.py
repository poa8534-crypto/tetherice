#!/usr/bin/env python3
"""Direct-to-relay fallback in the NAT lab. Run: unshare -Urn --mount python3 fallback.py

TetherICE signaling, then direct hole punching; relay probes start in parallel
after RELAY_AFTER seconds (a simplification of ICE, which checks relay pairs from
the start). The path in use is confirmed by PathBind. Not ICE, DTLS or TURN.
"""
import hashlib, json, statistics, time

import natlab
from natlab import SRV, Server, X25519PrivateKey, build, pub, pump, set_nat, sock, Peer

RELAY = (SRV, 5000)
RELAY_AFTER = 0.3


def call(srv, keys, timeout=3.0):
    peers = {"A": sock("A"), "B": sock("B")}
    srv.reg.clear()
    for n, s in peers.items():
        s.sendto(n.encode(), (SRV, 4000))
        s.sendto(n.encode(), RELAY)                 # reserve the relay in advance
    mapped = {}

    def h0(n, d, src):
        if n and src == (SRV, 3478):
            mapped[n] = tuple(json.loads(d))

    for s in peers.values():
        s.sendto(b"?", (SRV, 3478))
    assert pump(srv, peers, h0, lambda: len(mapped) == 2 and len(srv.reg) == 4, 2), "setup failed"

    a_sk, b_sk = keys
    pa, pb = Peer(a_sk, pub(b_sk), True), Peer(b_sk, pub(a_sk), False)
    fp = {n: hashlib.sha256(n.encode()).digest() for n in "AB"}
    target, path, bound, last = {}, {}, {}, {}
    t0 = time.monotonic()

    def box(n, tag, payload):
        peers[n].sendto(n.encode() + tag + payload, (SRV, 4000))

    def send(n, data, how):
        if how == "relay":
            peers[n].sendto(n.encode() + data, RELAY)
        else:
            peers[n].sendto(data, target[n])

    def tick():
        now = time.monotonic()
        for n in "AB":
            if n in target and n not in path and now - last.get(n, 0) >= 0.1:
                last[n] = now
                send(n, b"P", "direct")
                if now - t0 >= RELAY_AFTER:
                    send(n, b"P", "relay")

    def h(n, d, src):
        if n is None:
            return tick()
        if src == (SRV, 4000):
            tag, body = d[:1], d[1:]
            if tag == b"1":
                pb.read1(body, time.time_ns() // 1_000_000)
                box("B", b"2", pb.write2())
            elif tag == b"2":
                pa.read2(body)
                box("A", b"o", pa.disclose("offer", 0, {"typ": "srflx", "addr": mapped["A"]}))
            elif tag == b"o":
                target["B"] = tuple(pb.open(body)["b"]["addr"])
                box("B", b"a", pb.disclose("answer", 0, {"typ": "srflx", "addr": mapped["B"]}))
            elif tag == b"a":
                target["A"] = tuple(pa.open(body)["b"]["addr"])
            return
        how = "relay" if src == RELAY else "direct"
        kind = d[:1]
        if kind == b"P":
            if how == "direct":
                target[n] = src
            send(n, b"K", how)
        elif kind == b"K" and n not in path:
            if how == "direct":
                target[n] = src
            path[n] = how
            p = pa if n == "A" else pb
            send(n, b"B" + p.bind_tag(n == "A", 0, fp["A"], fp["B"]), how)
        elif kind == b"B":
            (pa if n == "A" else pb).check_bind(d[1:], 0, fp["A"], fp["B"])
            bound[n] = how

    box("A", b"1", pa.write1(time.time_ns() // 1_000_000))
    ok = pump(srv, peers, h, lambda: len(bound) == 2, timeout)
    ms = (time.monotonic() - t0) * 1000
    pump(srv, peers, lambda *a: None, lambda: False, 0.15)
    for s in peers.values():
        s.close()
    return ok, ms, sorted(set(bound.values()))


if __name__ == "__main__":
    build()
    srv = Server()
    keys = (X25519PrivateKey.generate(), X25519PrivateKey.generate())
    results = {}
    for ta in natlab.TYPES:
        for tb in natlab.TYPES:
            set_nat("A", ta)
            set_nat("B", tb)
            runs = [call(srv, keys) for _ in range(50)]
            good = [r for r in runs if r[0]]
            via_relay = sum("relay" in r[2] for r in good)
            med = statistics.median(r[1] for r in good) if good else None
            results[f"{ta}|{tb}"] = [len(good), via_relay, med]
            print(f"{ta} | {tb} | connected {len(good)}/50 | relayed {via_relay} | median {med and round(med)} ms", flush=True)
    json.dump(results, open(natlab.os.path.join(natlab.os.path.dirname(natlab.os.path.abspath(__file__)), "fallback_results.json"), "w"))
