#!/usr/bin/env python3
"""Bounded exhaustive exploration of the responder's record state machine.

Every attacker schedule of length 1..DEPTH over a fixed alphabet is executed
against the real code. This is testing, not formal verification.
"""
import copy, itertools, sys

from tetherice import Peer, Reject, X25519PrivateKey, pub

A_SK, B_SK = X25519PrivateKey.generate(), X25519PrivateKey.generate()


def session():
    a, b = Peer(A_SK, pub(B_SK), True, "no-host"), Peer(B_SK, pub(A_SK), False, "direct")
    b.read1(a.write1(1000), 1000)
    a.read2(b.write2())
    return a, b


def build():
    a, b = session()
    old, _ = session()                      # an earlier session between the same peers
    c = {"typ": "srflx"}
    msgs = {
        "offer0": (a.seal("offer", 0, {}), 0, True),
        "cand0": (a.seal("candidate", 0, c), 0, True),
        "host0": (a.seal("candidate", 0, {"typ": "host"}), 0, False),  # modified peer ignores policy
        "offer1": (a.seal("offer", 1, {}), 1, True),
        "cand1": (a.seal("candidate", 1, c), 1, True),
        "splice": (old.seal("offer", 0, {}), 0, False),
    }
    r = bytearray(msgs["offer0"][0])
    r[-1] ^= 1
    msgs["flipped"] = (bytes(r), 0, False)
    twin = copy.copy(b)
    twin.confirmed, twin.seen = True, set()
    msgs["reflect"] = (twin.disclose("answer", 0, {}), 0, False)
    return b, msgs


def run(b0, msgs, schedule):
    b = copy.copy(b0)
    b.seen = set()
    accepted, gen = [], 0
    for step in schedule:
        if step == "B-discloses":
            try:
                b.disclose("candidate", gen, {"typ": "srflx"})
            except Reject:
                continue
            assert any(x.startswith("offer") for x in accepted), ("disclosed before a genuine offer", schedule)
            continue
        rec, g, legit = msgs[step]
        try:
            b.open(rec)
        except Reject:
            continue
        assert legit, ("forged, spliced, reflected or forbidden record accepted", schedule)
        assert step not in accepted, ("record accepted twice", schedule)
        assert g >= gen, ("older generation accepted", schedule)
        accepted.append(step)
        gen = g
    return b, accepted


if __name__ == "__main__":
    depth = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    b0, msgs = build()
    alphabet = list(msgs) + ["B-discloses"]
    total = 0
    for k in range(1, depth + 1):
        for s in itertools.product(alphabet, repeat=k):
            run(b0, msgs, s)
            total += 1
        print(f"length {k}: cumulative schedules {total}", flush=True)
    print(f"OK: {total} schedules, alphabet {len(alphabet)}, no invariant violated")
    # progress property: a genuine record delivered too early must still be usable later
    _, acc = run(b0, msgs, ["cand0", "offer0", "cand0"])
    print("early candidate then redelivery accepted:", acc)
