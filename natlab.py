#!/usr/bin/env python3
"""NAT testbed in unprivileged Linux namespaces. Run: unshare -Urn --mount python3 natlab.py

Topology:  A -- natA -- wan -- natB -- B          srv (reflector, mailbox, relay) -- wan
One-way netem delay: host-nat 5 ms, nat-wan 10 ms, wan-srv 20 ms.
Raw UDP hole punching with peer-reflexive learning. This is NOT ICE or DTLS.
"""
import hashlib, json, os, random, select, socket, statistics, subprocess, sys, time

from tetherice import Peer, X25519PrivateKey, pub

NFT = "/usr/sbin/nft"
TC = "/usr/sbin/tc"
PUB = {"A": "198.51.100.1", "B": "198.51.100.5"}
LAN = {"A": "10.1.0.2", "B": "10.2.0.2"}
SRV = "203.0.113.2"
TYPES = ["full-cone", "port-restricted", "symmetric"]


def sh(cmd, ns=None):
    pre = ["ip", "netns", "exec", ns] if ns else []
    subprocess.run(pre + cmd.split(), check=True, capture_output=True)


def nft(ns, rules):
    subprocess.run(["ip", "netns", "exec", ns, NFT, "-f", "-"], input=rules, text=True, check=True)


def link(ns1, if1, ip1, ns2, if2, ip2, ms):
    sh(f"ip link add {if1} type veth peer name {if2}")
    for ns, i, a in ((ns1, if1, ip1), (ns2, if2, ip2)):
        sh(f"ip link set {i} netns {ns}")
        sh(f"ip addr add {a} dev {i}", ns)
        sh(f"ip link set {i} up", ns)
        sh(f"{TC} qdisc add dev {i} root netem delay {ms}ms", ns)


def build():
    sh("mount -t tmpfs none /run")
    os.makedirs("/run/netns")
    for ns in ("A", "natA", "wan", "natB", "B", "srv"):
        sh(f"ip netns add {ns}")
        sh("ip link set lo up", ns)
    link("A", "a0", "10.1.0.2/24", "natA", "in", "10.1.0.1/24", 5)
    link("B", "b0", "10.2.0.2/24", "natB", "in", "10.2.0.1/24", 5)
    link("natA", "out", "198.51.100.1/30", "wan", "wa", "198.51.100.2/30", 10)
    link("natB", "out", "198.51.100.5/30", "wan", "wb", "198.51.100.6/30", 10)
    link("srv", "s0", "203.0.113.2/30", "wan", "ws", "203.0.113.1/30", 20)
    sh("ip route add default via 10.1.0.1", "A")
    sh("ip route add default via 10.2.0.1", "B")
    sh("ip route add default via 198.51.100.2", "natA")
    sh("ip route add default via 198.51.100.6", "natB")
    sh("ip route add default via 203.0.113.1", "srv")
    for ns in ("natA", "natB", "wan"):
        sh("sysctl -qw net.ipv4.ip_forward=1", ns)


def set_nat(side, kind, filter_input=True):
    ns = "nat" + side
    snat = "masquerade fully-random" if kind == "symmetric" else "masquerade"
    pre = (f'chain pre {{ type nat hook prerouting priority -100; iifname "out" meta l4proto udp dnat to {LAN[side]}; }}'
           if kind == "full-cone" else "")
    # Without the input drop, an early unsolicited packet occupies the NAT's own
    # conntrack tuple and the later outbound flow is moved to another port.
    inp = ('chain inp { type filter hook input priority 0; iifname "out" meta l4proto udp drop; }'
           if filter_input else "")
    nft(ns, f'flush ruleset\ntable ip n {{ chain post {{ type nat hook postrouting priority 100; oifname "out" {snat}; }}\n{pre}\n{inp}\n}}')


def sock(ns, bind=("0.0.0.0", 0)):
    home = os.open("/proc/self/ns/net", os.O_RDONLY)
    fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    try:
        os.setns(fd, os.CLONE_NEWNET)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(bind)
    finally:
        os.setns(home, os.CLONE_NEWNET)
        os.close(fd)
        os.close(home)
    return s


class Server:
    """Reflector (3478), mailbox (4000), relay (5000). Driven by the same event loop."""

    def __init__(self):
        self.stun = sock("srv", (SRV, 3478))
        self.box = sock("srv", (SRV, 4000))
        self.relay = sock("srv", (SRV, 5000))
        self.reg = {}
        self.socks = [self.stun, self.box, self.relay]

    def handle(self, s):
        data, src = s.recvfrom(4096)
        if s is self.stun:
            s.sendto(json.dumps(src).encode(), src)
            return
        who, body = data[:1], data[1:]       # b"A" or b"B" = sender
        self.reg[(s, who)] = src
        other = b"B" if who == b"A" else b"A"
        if body and (s, other) in self.reg:
            s.sendto(body, self.reg[(s, other)])


def pump(srv, peers, handlers, done, timeout):
    end = time.monotonic() + timeout
    while not done():
        left = end - time.monotonic()
        if left <= 0:
            return False
        ready = select.select(srv.socks + list(peers.values()), [], [], min(left, 0.05))[0]
        for s in ready:
            if s in srv.socks:
                srv.handle(s)
            else:
                data, src = s.recvfrom(4096)
                handlers("A" if s is peers["A"] else "B", data, src)
        handlers(None, None, None)
    return True


def trial(srv, keys, mode, timeout=0.6):
    """mode: 'plain' (cleartext offer/answer) or 'tether' (TetherICE signaling)."""
    peers = {"A": sock("A"), "B": sock("B")}
    srv.reg.clear()
    for n, s in peers.items():                         # register with the mailbox
        s.sendto(n.encode(), (SRV, 4000))
    mapped = {}

    def h0(n, d, src):
        if n and src == (SRV, 3478):
            mapped[n] = tuple(json.loads(d))

    for s in peers.values():
        s.sendto(b"?", (SRV, 3478))
    assert pump(srv, peers, h0, lambda: len(mapped) == 2 and len(srv.reg) == 2, 2), "no reflector"

    a_sk, b_sk = keys
    pa, pb = Peer(a_sk, pub(b_sk), True), Peer(b_sk, pub(a_sk), False)
    fp = {n: hashlib.sha256(n.encode()).digest() for n in "AB"}
    target, got, bound, sent_probe = {}, {}, {}, {}

    def post(n, tag, payload):
        peers[n].sendto(n.encode() + tag + payload, (SRV, 4000))

    def cand(n):
        return {"typ": "srflx", "addr": mapped[n]}

    def probe(n):
        if n in target and n not in got:
            now = time.monotonic()
            if now - sent_probe.get(n, 0) >= 0.1:
                sent_probe[n] = now
                peers[n].sendto(b"P", target[n])

    def h(n, d, src):
        if n is None:
            for x in "AB":
                probe(x)
            return
        if src == (SRV, 4000):
            tag, body = d[:1], d[1:]
            if tag == b"1":                            # M1 at B
                pb.read1(body, time.time_ns() // 1_000_000)
                post("B", b"2", pb.write2())
            elif tag == b"2":                          # M2 at A
                pa.read2(body)
                post("A", b"o", pa.disclose("offer", 0, cand("A")))
            elif tag == b"o":                          # offer at B
                target["B"] = tuple(pb.open(body)["b"]["addr"])
                post("B", b"a", pb.disclose("answer", 0, cand("B")))
            elif tag == b"a":                          # answer at A
                target["A"] = tuple(pa.open(body)["b"]["addr"])
            elif tag == b"O":                          # plain offer at B
                target["B"] = tuple(json.loads(body)["addr"])
                post("B", b"A", json.dumps(cand("B")).encode())
            elif tag == b"A":
                target["A"] = tuple(json.loads(body)["addr"])
        elif d[:1] in (b"P", b"K"):                    # probe / probe ack (peer-reflexive)
            target[n] = src
            if d[:1] == b"P":
                peers[n].sendto(b"K", src)
            else:
                got[n] = time.monotonic()
                if mode == "tether":
                    p = pa if n == "A" else pb
                    peers[n].sendto(b"B" + p.bind_tag(n == "A", 0, fp["A"], fp["B"]), src)
        elif d[:1] == b"B" and mode == "tether":
            p = pa if n == "A" else pb
            p.check_bind(d[1:], 0, fp["A"], fp["B"])
            bound[n] = time.monotonic()

    t0 = time.monotonic()
    if mode == "tether":
        post("A", b"1", pa.write1(time.time_ns() // 1_000_000))
    else:
        post("A", b"O", json.dumps(cand("A")).encode())
    want = bound if mode == "tether" else got
    ok = pump(srv, peers, h, lambda: len(want) == 2, timeout)
    ms = (time.monotonic() - t0) * 1000
    # drain late packets so they do not leak into the next trial
    pump(srv, peers, lambda *a: None, lambda: False, 0.08)
    for s in peers.values():
        s.close()
    return ok, ms


def rtt(srv, via_relay, n=100):
    a, b = sock("A"), sock("B")
    out = []
    if via_relay:
        a.sendto(b"A", (SRV, 5000))
        b.sendto(b"B", (SRV, 5000))
        pump(srv, {}, lambda *x: None, lambda: len([k for k in srv.reg if k[0] is srv.relay]) == 2, 1)
        da, db = (SRV, 5000), (SRV, 5000)
    else:                                              # both full-cone for this measurement
        m = {}
        for name, s in (("A", a), ("B", b)):
            s.sendto(b"?", (SRV, 3478))
            while name not in m:
                for r in select.select(srv.socks + [s], [], [], 1)[0]:
                    if r is s:
                        m[name] = tuple(json.loads(s.recv(999)))
                    else:
                        srv.handle(r)
        da, db = m["B"], m["A"]
    peers = {"A": a, "B": b}
    for i in range(n):
        done = []

        def h(name, d, src):
            if name == "B":
                b.sendto((b"B" if via_relay else b"") + d[-4:], db)
            elif name == "A":
                done.append(time.monotonic())

        t = time.monotonic()
        a.sendto((b"A" if via_relay else b"") + b"ping", da)
        if pump(srv, peers, h, lambda: bool(done), 1):
            out.append((done[0] - t) * 1000)
    a.close()
    b.close()
    return out


def main(n=100):
    build()
    srv = Server()
    keys = (X25519PrivateKey.generate(), X25519PrivateKey.generate())
    res = {"trials_per_cell": n, "matrix": {}, "kernel": os.uname().release}
    for fi in (True, False):
        name = "filtered" if fi else "unfiltered"
        res["matrix"][name] = {}
        for ta in TYPES:
            for tb in TYPES:
                set_nat("A", ta, fi)
                set_nat("B", tb, fi)
                runs = [trial(srv, keys, "tether") for _ in range(n)]
                oks = [ms for ok, ms in runs if ok]
                res["matrix"][name][f"{ta}|{tb}"] = [len(oks), round(statistics.median(oks), 1) if oks else None]
                print(name, ta, tb, res["matrix"][name][f"{ta}|{tb}"], flush=True)
    set_nat("A", "full-cone")
    set_nat("B", "full-cone")
    res["setup_ms"] = {}
    for mode in ("plain", "tether"):
        runs = [trial(srv, keys, mode, 2) for _ in range(200)]
        res["setup_ms"][mode] = [ms for ok, ms in runs if ok]
        print(mode, len(res["setup_ms"][mode]), statistics.median(res["setup_ms"][mode]))
    res["rtt_ms"] = {"direct": rtt(srv, False), "relayed": rtt(srv, True)}
    print({k: (len(v), statistics.median(v)) for k, v in res["rtt_ms"].items()})
    json.dump(res, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "natlab_results.json"), "w"))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 100)
