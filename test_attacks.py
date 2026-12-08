#!/usr/bin/env python3
"""A hostile signaling server against the prototype. Run: python3 test_attacks.py"""
import hashlib, statistics, time

from tetherice import Peer, Reject, X25519PrivateKey, pub

A_SK, B_SK, M_SK = (X25519PrivateKey.generate() for _ in range(3))
NOW = 1_796_700_000_000  # milliseconds


def pair(pa="direct", pb="direct"):
    return Peer(A_SK, pub(B_SK), True, pa), Peer(B_SK, pub(A_SK), False, pb)


def connected(pa="direct", pb="direct"):
    a, b = pair(pa, pb)
    b.read1(a.write1(NOW), NOW)
    a.read2(b.write2())
    return a, b


def flip(m, i=40):
    return m[:i] + bytes([m[i] ^ 1]) + m[i + 1:]


def rejected(fn):
    try:
        fn()
    except Reject as e:
        return str(e)
    raise AssertionError("attack was accepted")


def t_normal():
    a, b = connected()
    assert b.open(a.disclose("offer", 0, {"fp": "aa"}))["t"] == "offer"
    assert a.open(b.disclose("answer", 0, {"fp": "bb"}))["t"] == "answer"
    return "offer and answer delivered"


def t_impostor_init():
    a, b = pair()
    m = Peer(M_SK, pub(B_SK), True)
    return rejected(lambda: b.read1(m.write1(NOW), NOW))


def t_impostor_resp():
    a, b = pair()
    m = Peer(M_SK, pub(A_SK), False)
    m1 = a.write1(NOW)
    return rejected(lambda: m.read1(m1, NOW))


def t_tamper1():
    a, b = pair()
    m1 = a.write1(NOW)
    return rejected(lambda: b.read1(flip(m1), NOW))


def t_tamper2():
    a, b = pair()
    b.read1(a.write1(NOW), NOW)
    m2 = b.write2()
    return rejected(lambda: a.read2(flip(m2)))


def t_replay1():
    a, b = pair()
    m1 = a.write1(NOW)
    b.read1(m1, NOW)
    return rejected(lambda: b.read1(m1, NOW + 1))


def t_replay_after_restart():
    a, b = pair()
    m1 = a.write1(NOW)
    b.read1(m1, NOW)
    b.write2()
    _, fresh = pair()  # responder lost its timestamp cache
    fresh.read1(m1, NOW + 5)
    fresh.write2()
    return rejected(lambda: fresh.disclose("candidate", 0, {"typ": "host"}))


def t_stale():
    a, b = pair()
    m1 = a.write1(NOW)
    return rejected(lambda: b.read1(m1, NOW + 600_000))


def t_kci():
    """B's static private key has leaked. The attacker forges M1 as A."""
    from tetherice import dh, hm, nonce, ChaCha20Poly1305
    _, b = pair()
    forger = Peer(M_SK, pub(B_SK), True)
    forger.k_pair = b.k_pair                       # computable from B's key
    real_start = forger._start

    def start_as_a():
        st = real_start()
        st.h = b._start().h                        # transcript with A's and B's public keys
        return st

    forger._start = start_as_a
    # ss = DH(A, B) is computable from B's private key; the forger never holds A's.
    import tetherice
    real_dh = tetherice.dh
    tetherice.dh = lambda sk, pk: real_dh(B_SK, pub(A_SK)) if sk is M_SK and pk == pub(B_SK) else real_dh(sk, pk)
    try:
        m1 = forger.write1(NOW)
    finally:
        tetherice.dh = real_dh
    b.read1(m1, NOW)                               # forgery accepted, as Noise level 1 predicts
    m2 = b.write2()
    rejected(lambda: b.disclose("candidate", 0, {"typ": "host"}))
    # Without A's private key the forger cannot compute se, so it cannot read M2.
    try:
        forger.read2(m2)
    except Reject:
        pass
    else:
        raise AssertionError("forger completed the handshake")
    junk = bytes(8) + ChaCha20Poly1305(hm(forger.st.ck, b"guess")).encrypt(nonce(0), b"{}", forger.st.h)
    return "M1 accepted, then " + rejected(lambda: b.open(junk)) + "; nothing disclosed"


def t_fast_retry():
    a, b = pair()
    b.read1(a.write1(NOW), NOW)
    b.read1(a.write1(NOW + 1), NOW + 1)   # retry 1 ms later with a new M1
    return "retry 1 ms later accepted"


def t_record_tamper():
    a, b = connected()
    r = a.disclose("offer", 0, {"fp": "aa"})
    return rejected(lambda: b.open(flip(r, 20)))


def t_record_replay():
    a, b = connected()
    r = a.disclose("offer", 0, {})
    b.open(r)
    return rejected(lambda: b.open(r))


def t_reflect():
    a, b = connected()
    r = a.disclose("offer", 0, {})
    return rejected(lambda: a.open(r))


def t_cross_session():
    a1, b1 = connected()
    old = a1.disclose("offer", 0, {})
    a2, b2 = connected()
    return rejected(lambda: b2.open(old))


def t_old_generation():
    a, b = connected()
    first = a.disclose("offer", 0, {})
    held = a.disclose("candidate", 0, {"typ": "srflx"})
    restart = a.disclose("offer", 1, {})
    b.open(first)
    b.open(restart)
    return rejected(lambda: b.open(held))


def t_policy():
    a, b = connected("relay-only", "direct")
    assert a.effective == b.effective == "relay-only"
    b.open(a.disclose("offer", 0, {}))
    return rejected(lambda: b.disclose("candidate", 0, {"typ": "host"}))


def t_early_disclosure():
    a, b = pair()
    b.read1(a.write1(NOW), NOW)
    b.write2()
    return rejected(lambda: b.disclose("candidate", 0, {"typ": "host"}))


def t_bind():
    a, b = connected()
    fa, fb, fm = (hashlib.sha256(x).digest() for x in (b"a", b"b", b"m"))
    b.check_bind(a.bind_tag(True, 0, fa, fb), 0, fa, fb)
    tag = a.bind_tag(True, 0, fa, fm)  # A saw a different certificate than B owns
    return rejected(lambda: b.check_bind(tag, 0, fa, fb))


TESTS = [
    ("Normal exchange (control)", t_normal),
    ("Impostor initiator", t_impostor_init),
    ("Message 1 redirected to impostor responder", t_impostor_resp),
    ("Bit flip in message 1", t_tamper1),
    ("Forged message 1 using responder's leaked key", t_kci),
    ("Bit flip in message 2", t_tamper2),
    ("Replay of message 1", t_replay1),
    ("Replay of message 1 after responder lost cache", t_replay_after_restart),
    ("Delayed delivery (10 min)", t_stale),
    ("Immediate retry of M1 (control)", t_fast_retry),
    ("Bit flip in encrypted offer", t_record_tamper),
    ("Replay of a record", t_record_replay),
    ("Reflection of a record to its sender", t_reflect),
    ("Splice record from an older session", t_cross_session),
    ("Delayed candidate from before ICE restart", t_old_generation),
    ("Host candidate under relay-only policy", t_policy),
    ("Candidate before liveness is proven", t_early_disclosure),
    ("Wrong DTLS certificate at path bind", t_bind),
]

if __name__ == "__main__":
    for name, fn in TESTS:
        print(f"PASS | {name} | {fn()}")

    a, b = pair()
    m1 = a.write1(NOW)
    b.read1(m1, NOW)
    m2 = b.write2()
    a.read2(m2)
    rec = a.disclose("candidate", 0, {"typ": "srflx", "ip": "203.0.113.7", "port": 54321})
    print(f"sizes: msg1={len(m1)} msg2={len(m2)} candidate_record={len(rec)} bytes")

    runs = []
    for i in range(500):
        t = time.perf_counter()
        connected()
        runs.append((time.perf_counter() - t) * 1000)
    print(f"handshake, both sides: median={statistics.median(runs):.2f} ms over {len(runs)} runs")
