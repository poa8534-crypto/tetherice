#!/usr/bin/env python3
"""TetherICE signaling in front of a real ICE + DTLS + SCTP stack (aiortc).

Run isolated, with no external network:
  unshare -Urn sh -c 'ip link set lo up; ip link add d0 type dummy;
    ip addr add 10.9.0.1/24 dev d0; ip link set d0 up; deps/venv/bin/python icetest.py'
Host candidates only (no STUN, no TURN, no NAT).
"""
import asyncio, hashlib, json, statistics, time

from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription
from cryptography.hazmat.primitives import serialization

from tetherice import Peer, Reject, X25519PrivateKey, pub

A_SK, B_SK = X25519PrivateKey.generate(), X25519PrivateKey.generate()


def new_pc():
    return RTCPeerConnection(RTCConfiguration(iceServers=[]))


def used_fingerprints(pc):
    """SHA-256 of the certificates actually used by DTLS, not of the SDP text."""
    t = pc.sctp.transport
    local = t._RTCDtlsTransport__local_certificate._cert
    peer = t._ssl.get_peer_certificate(as_cryptography=True)
    h = lambda c: hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).digest()
    return h(local), h(peer)


async def connect(offer_hook=None, answer_hook=None, a=None, b=None):
    """Plain WebRTC exchange between two real stacks; hooks stand for the signaling path."""
    a, b = a or new_pc(), b or new_pc()
    ch = a.createDataChannel("bind")
    inbox = {"A": asyncio.get_running_loop().create_future(), "B": asyncio.get_running_loop().create_future()}
    remote = {}

    @ch.on("message")
    def on_a(m):
        if not inbox["A"].done():
            inbox["A"].set_result(m)

    @b.on("datachannel")
    def on_dc(c):
        remote["c"] = c

        @c.on("message")
        def on_b(m):
            if not inbox["B"].done():
                inbox["B"].set_result(m)

    await a.setLocalDescription(await a.createOffer())
    offer = a.localDescription.sdp
    await b.setRemoteDescription(RTCSessionDescription(offer_hook(offer) if offer_hook else offer, "offer"))
    await b.setLocalDescription(await b.createAnswer())
    answer = b.localDescription.sdp
    await a.setRemoteDescription(RTCSessionDescription(answer_hook(answer) if answer_hook else answer, "answer"))
    for _ in range(500):
        if ch.readyState == "open" and "c" in remote and remote["c"].readyState == "open":
            return a, b, ch, remote["c"], inbox
        if "failed" in (a.connectionState, b.connectionState):
            break
        await asyncio.sleep(0.01)
    await a.close()
    await b.close()
    return None


async def tether_call():
    """Offer and answer travel only inside TetherICE records; PathBind runs over the data channel."""
    pa, pb = Peer(A_SK, pub(B_SK), True), Peer(B_SK, pub(A_SK), False)
    t0 = time.perf_counter()
    pb.read1(pa.write1(time.time_ns() // 1_000_000), time.time_ns() // 1_000_000)
    pa.read2(pb.write2())
    sizes = []

    def a_to_b(sdp):
        rec = pa.disclose("offer", 0, {"sdp": sdp})
        sizes.append(len(rec))
        return pb.open(rec)["b"]["sdp"]

    def b_to_a(sdp):
        rec = pb.disclose("answer", 0, {"sdp": sdp})
        sizes.append(len(rec))
        return pa.open(rec)["b"]["sdp"]

    a, b, ch_a, ch_b, inbox = await connect(a_to_b, b_to_a)
    la, ra = used_fingerprints(a)
    lb, rb = used_fingerprints(b)
    ch_a.send(pa.bind_tag(True, 0, la, ra))
    ch_b.send(pb.bind_tag(False, 0, rb, lb))
    pb.check_bind(await asyncio.wait_for(inbox["B"], 5), 0, rb, lb)
    pa.check_bind(await asyncio.wait_for(inbox["A"], 5), 0, la, ra)
    ms = (time.perf_counter() - t0) * 1000
    await a.close()
    await b.close()
    return ms, sizes


def swap_fingerprint(attacker_pc_sdp):
    fps = [l for l in attacker_pc_sdp.splitlines() if l.startswith("a=fingerprint:")]

    def hook(sdp):
        out, done = [], False
        for line in sdp.splitlines():
            if line.startswith("a=fingerprint:"):
                if not done:
                    out += fps
                    done = True
                continue
            out.append(line)
        return "\r\n".join(out) + "\r\n"

    return hook


async def main(n=50):
    runs = [await tether_call() for _ in range(n)]
    ms = sorted(r[0] for r in runs)
    print(f"T1 TetherICE + real ICE/DTLS/SCTP + PathBind: {len(ms)}/{n} calls bound; median {statistics.median(ms):.0f} ms, "
          f"p95 {ms[int(.95 * n) - 1]:.0f} ms; offer record {runs[0][1][0]} B, answer record {runs[0][1][1]} B")

    # T2: the real DTLS stack must refuse a signaled fingerprint that does not match
    dummy = new_pc()
    dummy.createDataChannel("x")
    await dummy.setLocalDescription(await dummy.createOffer())
    res = await connect(answer_hook=swap_fingerprint(dummy.localDescription.sdp))
    print("T2 rewritten fingerprint, stock DTLS check:", "CONNECTED (bad)" if res else "connection failed (good)")
    await dummy.close()

    # T3: tampering with the encrypted offer record
    pa, pb = Peer(A_SK, pub(B_SK), True), Peer(B_SK, pub(A_SK), False)
    pb.read1(pa.write1(1), 1)
    pa.read2(pb.write2())
    rec = bytearray(pa.disclose("offer", 0, {"sdp": "v=0"}))
    rec[-1] ^= 1
    try:
        pb.open(bytes(rec))
        print("T3 modified offer record: ACCEPTED (bad)")
    except Reject as e:
        print("T3 modified offer record: rejected,", e)

    # T4: a man in the middle M, while A and B hold each other's REAL fingerprints
    # (what authenticated signaling delivers). A <-> M and M <-> B are real DTLS legs.
    from aiortc import rtcdtlstransport
    cls = rtcdtlstransport.RTCDtlsTransport
    original = cls._validate_peer_identity

    def fingerprint_lines(pc):
        cert = pc._RTCPeerConnection__certificates[0]
        return "\r\n".join(f"a=fingerprint:{f.algorithm} {f.value}" for f in cert.getFingerprints())

    async def spliced_legs():
        a, b = new_pc(), new_pc()
        left = await connect(answer_hook=swap_fingerprint(fingerprint_lines(b)), a=a)    # A is told B's certificate
        right = await connect(offer_hook=swap_fingerprint(fingerprint_lines(a)), b=b)    # B is told A's certificate
        return left, right

    left, right = await spliced_legs()
    print("T4 control, library check ON: man in the middle", "connected (bad)" if left or right else "refused on both legs (good)")

    cls._validate_peer_identity = lambda self, params: None
    try:
        left, right = await spliced_legs()
        a, m1, ch_a, ch_m1, in_l = left
        m2, b, ch_m2, ch_b, in_r = right
        pa, pb = Peer(A_SK, pub(B_SK), True), Peer(B_SK, pub(A_SK), False)
        pb.read1(pa.write1(1), 1)
        pa.read2(pb.write2())
        la, ra = used_fingerprints(a)
        lb, rb = used_fingerprints(b)
        ch_a.send(pa.bind_tag(True, 0, la, ra))
        tag = await asyncio.wait_for(in_l["B"], 5)         # M receives A's tag...
        ch_m2.send(tag)                                    # ...and forwards it to B
        got = await asyncio.wait_for(in_r["B"], 5)
        try:
            pb.check_bind(got, 0, rb, lb)
            print("T4 library check OFF: both legs connected, PathBind ACCEPTED (bad)")
        except Reject as e:
            print("T4 library check OFF: both legs connected, PathBind rejected,", e)
        for pc in (a, m1, m2, b):
            await pc.close()
    finally:
        cls._validate_peer_identity = original


if __name__ == "__main__":
    asyncio.run(main())
