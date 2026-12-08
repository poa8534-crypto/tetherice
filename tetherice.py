#!/usr/bin/env python3
"""TetherICE signaling layer: research prototype, not production code.

Noise_KK_25519_ChaChaPoly_SHA256 plus the record, replay, policy and path-bind
rules from the report. ICE, DTLS and TURN are NOT implemented here.
"""
import hashlib, hmac, json, struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

PROTOCOL = b"Noise_KK_25519_ChaChaPoly_SHA256"
PROLOGUE = b"TetherICE/1"
POLICY = {"direct": 0, "no-host": 1, "relay-only": 2}  # higher is stricter


class Reject(Exception):
    pass


def hm(k, d):
    return hmac.new(k, d, hashlib.sha256).digest()


def hkdf2(ck, ikm):
    t = hm(ck, ikm)
    a = hm(t, b"\x01")
    return a, hm(t, a + b"\x02")


def pub(sk):
    return sk.public_key().public_bytes_raw()


def dh(sk, pk):
    return sk.exchange(X25519PublicKey.from_public_bytes(pk))


def nonce(n):
    return b"\0" * 4 + struct.pack("<Q", n)


class Symmetric:
    def __init__(self):
        self.h = PROTOCOL if len(PROTOCOL) <= 32 else hashlib.sha256(PROTOCOL).digest()
        self.h = self.h.ljust(32, b"\0")
        self.ck, self.k, self.n = self.h, None, 0

    def mix_hash(self, d):
        self.h = hashlib.sha256(self.h + d).digest()

    def mix_key(self, ikm):
        self.ck, self.k = hkdf2(self.ck, ikm)
        self.n = 0

    def encrypt(self, p):
        c = ChaCha20Poly1305(self.k).encrypt(nonce(self.n), p, self.h)
        self.n += 1
        self.mix_hash(c)
        return c

    def decrypt(self, c):
        try:
            p = ChaCha20Poly1305(self.k).decrypt(nonce(self.n), c, self.h)
        except Exception:
            raise Reject("handshake authentication failed")
        self.n += 1
        self.mix_hash(c)
        return p


class Peer:
    def __init__(self, static, remote_static, initiator, policy="direct"):
        self.s, self.rs, self.initiator, self.policy = static, remote_static, initiator, policy
        self.last_ts = 0          # responder: highest accepted msg1 timestamp (persist in production)
        self.k_pair = hm(dh(static, remote_static), b"TetherICE/1 pair")
        self.effective = None
        self.confirmed = False

    def _start(self):
        st = Symmetric()
        st.mix_hash(PROLOGUE)
        mine, theirs = pub(self.s), self.rs
        for k in ([mine, theirs] if self.initiator else [theirs, mine]):
            st.mix_hash(k)
        return st

    # --- message 1: -> e, es, ss
    def write1(self, ts):
        st = self.st = self._start()
        self.e = X25519PrivateKey.generate()
        st.mix_hash(pub(self.e))
        st.mix_key(dh(self.e, self.rs))
        st.mix_key(dh(self.s, self.rs))
        body = pub(self.e) + st.encrypt(json.dumps({"ts": ts, "policy": self.policy}).encode())
        return body + hm(self.k_pair, b"mac1" + body)[:16]

    def read1(self, msg, now):
        body, mac1 = msg[:-16], msg[-16:]
        if not hmac.compare_digest(mac1, hm(self.k_pair, b"mac1" + body)[:16]):
            raise Reject("mac1 mismatch (dropped before any per-message DH)")
        st = self._start()
        re = body[:32]
        st.mix_hash(re)
        st.mix_key(dh(self.s, re))
        st.mix_key(dh(self.s, self.rs))
        p = json.loads(st.decrypt(body[32:]))
        if abs(now - p["ts"]) > 120_000:
            raise Reject("stale timestamp")
        if p["ts"] <= self.last_ts:
            raise Reject("replayed message 1")
        self.last_ts, self.st, self.re = p["ts"], st, re
        self.peer_policy = p["policy"]
        self.confirmed = False

    # --- message 2: <- e, ee, se
    def write2(self):
        st = self.st
        e = X25519PrivateKey.generate()
        st.mix_hash(pub(e))
        st.mix_key(dh(e, self.re))
        st.mix_key(dh(e, self.rs))
        msg = pub(e) + st.encrypt(json.dumps({"policy": self.policy}).encode())
        self._split(self.peer_policy)
        return msg

    def read2(self, msg):
        st = self.st
        re = msg[:32]
        st.mix_hash(re)
        st.mix_key(dh(self.e, re))
        st.mix_key(dh(self.s, re))
        p = json.loads(st.decrypt(msg[32:]))
        self._split(p["policy"])
        self.confirmed = True     # responder proved key possession on this exchange

    def _split(self, peer_policy):
        st = self.st
        k1, k2 = hkdf2(st.ck, b"")
        self.send_k, self.recv_k = (k1, k2) if self.initiator else (k2, k1)
        self.h = st.h
        self.k_bind = hm(st.ck, b"TetherICE/1 bind" + st.h)
        self.effective = max((self.policy, peer_policy), key=POLICY.__getitem__)
        self.send_n, self.seen, self.gen = 0, set(), 0

    # --- transport records with explicit counter (Noise section 11.4)
    def seal(self, kind, gen, body):
        hdr = struct.pack("<Q", self.send_n)
        data = json.dumps({"t": kind, "gen": gen, "b": body}).encode()
        out = hdr + ChaCha20Poly1305(self.send_k).encrypt(nonce(self.send_n), data, self.h)
        self.send_n += 1
        return out

    def open(self, rec):
        n = struct.unpack("<Q", rec[:8])[0]
        try:
            data = ChaCha20Poly1305(self.recv_k).decrypt(nonce(n), rec[8:], self.h)
        except Exception:
            raise Reject("record authentication failed")
        if n in self.seen:
            raise Reject("replayed record")
        m = json.loads(data)
        if not self.confirmed:
            if m["t"] != "offer":
                # counter is NOT consumed, so the record can be processed after the offer
                raise Reject("first initiator record must be the offer")
            self.confirmed = True
        self.seen.add(n)
        if m["gen"] < self.gen:
            raise Reject("stale ICE generation")
        self.gen = m["gen"]
        if m["t"] == "candidate" and not self.allowed(m["b"]["typ"]):
            raise Reject("candidate type forbidden by effective policy")
        return m

    def allowed(self, typ):
        return {"direct": True, "no-host": typ != "host", "relay-only": typ == "relay"}[self.effective]

    def disclose(self, kind, gen, body):
        """The only way addresses and DTLS parameters leave this peer."""
        if not self.confirmed:
            raise Reject("no disclosure before the peer proves liveness")
        if kind == "candidate" and not self.allowed(body["typ"]):
            raise Reject("local policy forbids this candidate")
        return self.seal(kind, gen, body)

    # --- path bind, sent inside the DTLS data channel
    def bind_tag(self, role_initiator, gen, fp_i, fp_r):
        role = b"I" if role_initiator else b"R"
        return hm(self.k_bind, role + struct.pack("<I", gen) + fp_i + fp_r)

    def check_bind(self, tag, gen, fp_i, fp_r):
        if not hmac.compare_digest(tag, self.bind_tag(not self.initiator, gen, fp_i, fp_r)):
            raise Reject("path bind mismatch")
