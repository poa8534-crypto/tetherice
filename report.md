# TetherICE: signaling that stays authenticated from the first message to the relayed path

**G Tarun Kumar**

*Technical report, not peer reviewed. December 2026.*

**AI-use statement.** This work was produced with substantial generative AI assistance (Anthropic's Claude, via Claude Code). The AI was used to select the topic, search the literature, draft the protocol design and proof sketches, write the prototype, test and verification code, run the experiments and write the text. The author is responsible for the content. It has not been peer reviewed.

<p><strong>Contents</strong></p>

[TOC]

## 1. Executive summary

Two devices behind NATs cannot simply dial each other. They exchange addresses and keys through a signaling server, probe candidate paths with ICE [1], and fall back to a TURN relay [3] when no direct path works. The weak point is signaling. WebRTC authenticates the DTLS channel by a certificate fingerprint carried in signaling, so whoever can rewrite signaling can place themselves in the middle [8][9]. TLS to the server protects the hop, not the message from the server itself.

**TetherICE** keeps ICE [1] (with trickling [4]), STUN, TURN and DTLS [12] unchanged and wraps their signaling in an end-to-end channel between two peers who have pinned each other's keys.

| Property | Mechanism | Evidence in this report |
|---|---|---|
| The server cannot read or alter offers, answers or candidates | Noise KK session [17] | §5.2, §5.5 |
| The callee reveals no address until the caller proves it is live | Disclosure gate | Theorem 1, §5.5, §5.6 |
| Privacy policy cannot be downgraded | Stricter policy wins, inside the handshake | Proposition 3 |
| The DTLS association in use belongs to the signaling session | PathBind inside each new DTLS association, before any data | Theorem 2 |
| Relays see only ciphertext and are replaceable | End-to-end DTLS, two relays | §3.7, §4.4 |

**Main results from our own work.** The signaling prototype passed 18 attack and control cases. Running all 597,870 attacker message orderings up to length six violated no safety property, and exposed one progress bug that we fixed (§5.6). In a lab of real Linux NATs, hole punching succeeded in exactly the six of nine NAT pairings that theory predicts when the NAT firewall drops unsolicited input, and in only five without that rule (§6.2). TetherICE costs about one extra signaling round trip at setup (§6.3).

With a real ICE and DTLS stack, 50 of 50 calls connected and passed PathBind, and with the library's certificate check switched off, PathBind still stopped a man in the middle that the DTLS layer then accepted (§6.4). In the NAT lab, 450 of 450 calls connected once relay fallback was enabled (§6.3). A symbolic ProVerif model proved the main secrecy and agreement properties when no key is compromised (§5.8).

**What we did not do.** We did not use TURN, run ICE across NATs, test on the public internet, complete a computational proof, or model replay counters, rendezvous tags or restarts formally.

### 1.1 Background: why this is hard

**NAT behaviour.** RFC 4787 [13] describes a NAT by two independent choices. *Mapping*: does an internal socket keep the same external address and port for every destination (endpoint-independent), or get a new one per destination (endpoint-dependent)? *Filtering*: which outside senders may reach that mapping? The RFC requires endpoint-independent mapping, noting that failing this forces the use of a relay. Deployed NATs do not all comply.

**Traversal.** Hole punching has both peers send to each other's public mapping so that each NAT sees an outbound flow first [18]. Ford et al. found that about 82% of the NATs they tested supported UDP hole punching [18]. A 2011 live measurement found that about 64% of peers in one P2P network sat behind a NAT or firewall that should allow it, and that over 80% of attempts between those peers succeeded [24]. A 2025 study of libp2p's protocol (not ICE) reported 70% ± 7.1% success for the punching stage when its prerequisites held [22]. A relay therefore remains necessary.

**The authentication dependency.** In DTLS-SRTP, peers use self-signed certificates and compare them with fingerprints received in SDP [6][11]. Two things can go wrong: the fingerprint is altered in signaling, or an implementation fails to compare it correctly. The second is not hypothetical. Bach et al. (USENIX Security 2026) tested DTLS in real services and found that 19 of 33 media server implementations had flaws allowing authentication to be broken at the DTLS layer, 9 of them demonstrably exploitable for media [25]. One server overwrote the fingerprint from SDP while reading the peer's certificate, so the check always passed. These were client-to-media-server connections, not the peer-to-peer case we target, but the code pattern can occur there too. The same paper notes that neither SDES nor DTLS-SRTP protects against an actively malicious signaling server.

**Privacy.** ICE gathers addresses by design. WebRTC has been shown to disclose client addresses even when a VPN is in use [26], and a 2025 cross-browser measurement revisits this exposure [27]. RFC 8828 [14] defines address-handling modes, and RFC 8827 [9] asks that applications be able to delay ICE until the user answers and to use relays only.

### 1.2 Related work

| Work | What it provides | What it leaves open for our problem |
|---|---|---|
| WebRTC security architecture [8][9] | Fingerprint binding; consent; optional identity providers | States that a signaling server can mount a man-in-the-middle unless keys are verified independently; identity providers have seen little adoption |
| Unknown key-share defences [10] | TLS extensions binding `tls-id` and identity to the handshake | Notes that preventing session concatenation also needs authenticated signaling, which it does not define |
| Signal calling (2017) [28] | Sends offers, answers and candidates over the existing Signal Protocol channel; no separate code to compare | The closest prior art. It depends on having a Signal-style messaging identity and channel |
| Tailscale "disco" [36] | Encrypted discovery messages, including a peer's endpoints, passed through an untrusted relay in a standalone product | Strong prior art for encrypted endpoint exchange; it serves a WireGuard data plane, not ICE with DTLS fingerprints |
| Alpenhorn [37] | Pairwise secrets ratcheted per period ("keywheel") for forward-secret dialing metadata | Not a NAT traversal or transport-binding protocol |
| WebRTC endpoint authenticity [38] | Identifies attacks on the identity-provider architecture | Motivates not depending on a third-party identity provider |
| ZRTP [29] | In-band key agreement with a spoken short authentication string | Relies on users comparing the string |
| WireGuard [23] | Noise-based tunnel; timestamp replay protection | A tunnel, not ICE signaling; not usable from a browser |
| Noise analyses | Noise Explorer verified the stated goals of the fundamental patterns, which include KK [30]; a computational model proves eight of 15 basic patterns [31]; an automated spectral analysis found missing assumptions and cases where a "higher" level is weaker [32] | Noise* additionally provides verified implementations [39]. None of these covers our composition with ICE and DTLS |
| WireGuard proofs | Computational [33] and machine-checked [34] proofs of a related Noise-based protocol | Do not transfer automatically to KK or to our additions |

### 1.3 What is original here, and what is not

**Not ours:** Noise KK, ICE, TURN, DTLS, consent freshness, timestamp replay protection, the idea of sending call signaling through an end-to-end channel [28], and relay-only privacy modes [9][14].

**Also not ours:** encrypted endpoint exchange through an untrusted relay [36], rendezvous values derived from pairwise secrets [37], rejecting junk before public-key work (WireGuard's `mac1` [23]), and waiting for an application-layer signal before sending media, which protected some applications in [25].

**Our design contribution** is how these are composed to secure WebRTC-style ICE and DTLS-fingerprint signaling:

1. **A disclosure schedule derived from Noise's own security levels.** Each field is placed in the earliest message whose guarantees are strong enough for it (§3.2), and the callee's gate is stated and proved (Theorem 1).
2. **PathBind.** A data gate keyed from the signaling handshake that checks the certificates actually in use, in every new DTLS association, before any media (Theorem 2).
3. **Policy as a join.** Both peers compute the stricter of two policies from authenticated data, with no negotiation step to attack.
4. **Contact-only wake-up.** Rotating tags and a `mac1` keyed by the pair secret let strangers be dropped before any per-message public-key operation.

We did not find this combination in the sources we reviewed. That is not an exhaustive prior-art search, and we claim no new cryptographic primitive.

### 1.4 Notation

| Symbol | Meaning |
|---|---|
| s_A, S_A | A's static X25519 private and public key (likewise for B) |
| e_A, E_A | Per-attempt ephemeral key pair |
| DH(x, Y) | X25519 function |
| ck, h | Noise chaining key and handshake hash |
| k_pair, k_bind | Long-term pair key; per-session PathBind key |
| gen | ICE generation, incremented at each restart |
| n | DTLS association number within a session, incremented only when a new DTLS association starts |
| fp_A, fp_B | SHA-256 fingerprints of the DTLS certificates |

## 2. Scope and threat model

### 2.1 Participants and trust

| Component | Role | Trust |
|---|---|---|
| Peer A (initiator), Peer B (responder) | Hold static keys; run ICE and DTLS | Trusted: device, key store and client code |
| Signaling mailbox | Forwards opaque blobs addressed by a tag | Untrusted. Needed for availability only |
| STUN server | Reports a peer's public mapping | Untrusted. A false answer can cause failed or misdirected checks, which ICE credentials and consent limit |
| TURN relay | Forwards packets when no direct path works | Untrusted for content; sees metadata |

### 2.2 Assumptions

- A and B obtained each other's static public key through an authentic channel beforehand (QR code in person, or comparing a safety number). **First-contact trust and key directories are out of scope.**
- Client code reaches the device by a route the signaling operator does not control. A web page served by that operator can be replaced by it, which would void every claim below.
- The DTLS stack verifies proof of possession of the certificate key. Standard primitives are secure. Clocks agree to within two minutes.

### 2.3 Attacker capabilities and goals

The attacker may control the mailbox and any relay, read, drop, delay, replay, reorder, redirect and forge any network message, run their own client with their own keys, and later compromise long-term keys. They cannot run code on an uncompromised peer.

| ID | Security goal |
|---|---|
| G1 | Mutual authentication of the two pinned peers |
| G2 | Confidentiality and integrity of all signaling, including addresses, against the server |
| G3 | Replayed or stale signaling discloses nothing and does not change the path |
| G4 | The DTLS association belongs to the peers who ran the signaling session |
| G5 | No silent weakening of a peer's address-privacy policy |
| G6 | Recovery from network change or relay failure without losing G1 to G5 |
| G7 | Limited abuse of relays and of peers' resources |

Non-goals: anonymity against a network observer, availability against an attacker who can block all paths, and protection of a compromised endpoint.

### 2.4 STRIDE view

| Threat | Example | Countermeasure | Residual |
|---|---|---|---|
| Spoofing | Impersonate a contact | Pinned static keys | Stolen device key |
| Tampering | Swap a fingerprint | AEAD records; PathBind | None known within assumptions |
| Repudiation | Deny placing a call | Not addressed | No signatures by design |
| Information disclosure | Call someone to learn their IP | Disclosure gate and policy | A real contact learns what policy allows |
| Denial of service | Flood M1; block UDP | `mac1`, rate limits, TLS/TCP relay | Network-level blocking |
| Elevation of privilege | Use a relay to reach internal hosts | Relay deny-list and quotas [21] | Misconfigured relay |

## 3. Protocol architecture

<figure><img src="architecture.svg"><figcaption>Figure 1. Roles and trust boundaries. Red dashed boxes are outside the trust boundary.</figcaption></figure>

### 3.1 Identity and discovery

Each device has one static X25519 key pair. Both sides derive

<div class="eq">k<sub>pair</sub> = HMAC-SHA256( DH(s<sub>A</sub>, S<sub>B</sub>), "TetherICE/1 pair" )<span>(1)</span></div>
<div class="eq">tag(d, t) = Trunc<sub>128</sub>( HMAC( k<sub>pair</sub>, "rv" ‖ d ‖ ⌊t / 3600⌋ ) )<span>(2)</span></div>

where d is the direction. A device subscribes to the current and previous tags for each contact. The mailbox needs no account names and cannot compute future tags. Rotation gives only limited unlinkability (§5.7).

### 3.2 Authenticated channel and disclosure schedule

We use `Noise_KK_25519_ChaChaPoly_SHA256` [17] with prologue `TetherICE/1`. KK fits because both static keys are already known: no identity key crosses the network. The handshake mixes four DH results into ck, in this order:

<div class="eq">es = DH(e<sub>A</sub>, S<sub>B</sub>),  ss = DH(s<sub>A</sub>, S<sub>B</sub>),  ee = DH(e<sub>A</sub>, E<sub>B</sub>),  se = DH(s<sub>A</sub>, E<sub>B</sub>)<span>(3)</span></div>

The idea that encrypted messages with different strengths precede full authentication has a formal treatment in [31]. Noise rates each payload's sender authentication (0–2) and destination confidentiality (0–5) [17]:

| Message | Tokens | Source | Destination | What we therefore put in it |
|---|---|---|---|---|
| M1 (A→B) | e, es, ss | 1: forgeable if B's key leaks | 2: replayable; no forward secrecy against B's key | Timestamp and policy only |
| M2 (B→A) | e, ee, se | 2 | 4: weak forward secrecy | Policy only |
| Later records | transport | 2 | 5: strong forward secrecy | Fingerprints, ICE credentials, candidates |

**Nothing sensitive is placed in M1 or M2.** The price is one extra round trip, measured in §6.3. The mailbox may reorder or drop, so records carry an explicit 64-bit counter, as section 11.4 of the Noise specification permits.

### 3.3 Message layout

```
M1     | tag 16 | E_A 32 | AEAD( {ts, policy} )          | mac1 16 |
M2     | tag 16 | E_B 32 | AEAD( {policy} )              |
Record | tag 16 | counter 8 | AEAD( {type, gen, body} )  |
mac1   = Trunc128( HMAC( k_pair, "mac1" || E_A || AEAD_M1 ) )
```

`ts` is in milliseconds, so an immediate retry is accepted; a production client should use WireGuard's TAI64N format [23].

<figure><img src="chart-bytes.svg"><figcaption>Figure 2. Exact byte composition of the handshake messages, excluding the tag (prototype JSON payloads with a 13-digit millisecond timestamp and policy "direct").</figcaption></figure>

**Deviation from Noise:** the specification uses empty associated data for transport messages [17]; we pass h. Per-session keys already separate sessions, so this is redundant defence. A production encoding should use a compact binary format and padding.

### 3.4 Binding signaling to the transport

The offer and answer carry the fingerprint of a **fresh, per-session** DTLS certificate [6], the `tls-id` [7] and the ICE `ufrag`/`pwd`. DTLS fails unless the certificate matches; ICE checks are protected with `pwd` [1][2], which neither mailbox nor relay sees; and where the TLS stack allows it, `external_session_id` [10] is also checked. After DTLS completes, each side sends over the data channel:

<div class="eq">k<sub>bind</sub> = HMAC( ck<sub>final</sub>, "TetherICE/1 bind" ‖ h<sub>final</sub> )<span>(4)</span></div>
<div class="eq">PathBind = HMAC( k<sub>bind</sub>, role ‖ n ‖ fp<sub>A</sub> ‖ fp<sub>B</sub> )<span>(5)</span></div>

Here fp = SHA-256 of the DER certificate, computed locally. Noise advises using h, not ck, for channel binding [17]; we key from ck because h is computable by anyone who sees the transcript, and we include h in the input. This is a second deviation.

**Apart from PathBind itself, no media or application data is sent, and none is accepted, until the peer's PathBind for the current DTLS association has verified.**

**Scope across ICE restarts.** An ICE restart does not by default create a new DTLS association [7]. The existing DTLS keys keep authenticating traffic on the new path, so no new PathBind is needed; it is repeated only when a new association starts.

The fields of (5) have fixed length (1, 4, 32 and 32 bytes), so the encoding is unambiguous. Each side must take the fingerprints from the certificates **actually used** by DTLS (in browsers, where exposed, `RTCDtlsTransport.getRemoteCertificates()`), not from the variable that holds the signaled value. A mismatch closes DTLS **and releases the ICE candidate pair**; Bach et al. observed applications that rejected a certificate late but left the ICE pair active [25].

### 3.5 ICE in this design

NAT traversal is standard ICE. Each candidate has priority [1]

<div class="eq">priority = 2<sup>24</sup>·type_pref + 2<sup>8</sup>·local_pref + (256 − component)<span>(6)</span></div>

and with the recommended type preferences and local_pref = 65535, component 1:

| Candidate type | type_pref | priority |
|---|---|---|
| host | 126 | 2,130,706,431 |
| peer-reflexive | 110 | 1,862,270,975 |
| server-reflexive | 100 | 1,694,498,815 |
| relayed | 0 | 16,777,215 |

With G the controlling agent's candidate priority and D the controlled agent's, pairs are ordered by [1]

<div class="eq">pair_priority = 2<sup>32</sup>·min(G, D) + 2·max(G, D) + [G &gt; D]<span>(7)</span></div>

The minimum dominates, so a pair involving a relay ranks below a pair without one: direct paths are normally preferred without any extra rule (nomination remains the controlling agent's choice). Relay allocation and checks run alongside direct checks, so fallback needs no second gathering phase. We cap each side at 32 candidates per generation; ICE's default limit of 100 pairs applies on top [1].

### 3.6 Path policy

| Policy | Candidates a peer may signal | Peer learns | Use |
|---|---|---|---|
| `direct` (rank 0) | host, server-reflexive, relay | Public and possibly local address | Known contacts, lowest latency |
| `no-host` (rank 1) | server-reflexive, relay | Public address, not LAN addresses | Default |
| `relay-only` (rank 2) | relay | The relay's address | Unfamiliar or high-risk contacts |

<div class="eq">effective = max<sub>rank</sub>( policy<sub>A</sub>, policy<sub>B</sub> )<span>(8)</span></div>

Under an effective `relay-only` policy both clients must also set `iceTransportPolicy: "relay"` and blank the related-address field of relay candidates, which otherwise repeats the public address [5].

### 3.7 Relay rules

- TURN credentials are short-lived and per session [19] or use OAuth [15]. TURN allocations default to 10 minutes and permissions expire after 5 minutes unless refreshed [3].
- The relay denies peer addresses in loopback, private, link-local, multicast and cloud-metadata ranges. Relaying to internal services through an open TURN server is a demonstrated attack [21].
- Quotas limit allocations, bandwidth and lifetime per credential.
- Clients hold at least two relays from different operators, over UDP and TLS/TCP.

## 4. Message flow

### 4.1 Normal flow

<figure><img src="flow-normal.svg"><figcaption>Figure 3. Normal connection setup.</figcaption></figure>

### 4.2 State machines

<figure><img src="state.svg" class="state"><figcaption>Figure 4. Initiator and responder states. The responder's disclosure stays locked until the first valid offer record.</figcaption></figure>

### 4.3 Validation rules

| Message | Authenticated by | Receiver checks, in order. Any failure: drop silently |
|---|---|---|
| M1 | `mac1`, then Noise `ss` | Known tag; `mac1`; AEAD; timestamp within 120 s and greater than the last accepted from this peer; rate limit |
| M2 | Noise `ee`, `se` | Matches an outstanding M1; AEAD; known policy |
| offer / answer | Record keys | AEAD; counter unused; gen not older than current; first record at B must be the offer |
| candidate | Record keys | As above; type allowed by (8); address not multicast or unspecified; at most 32 per generation |
| STUN checks | ICE `pwd` | Username and MESSAGE-INTEGRITY [1][2] |
| DTLS | Certificate | Fingerprint equals the signaled value |
| PathBind | k_bind | Sender role is the other side; n current; equation (5) over certificates in use |

A record that arrives before the offer is held back and **its counter is not marked used**.

### 4.4 Failure and recovery

<figure><img src="flow-recovery.svg"><figcaption>Figure 5. Loss of consent and fallback to a relay.</figcaption></figure>

Consent expires 30 seconds after the last valid STUN response, and a peer must then stop sending; checks are paced at an interval randomised between 0.8 and 1.2 times the base interval [16]. A restart uses new `ufrag`/`pwd` and increments gen. If both peers restart at once, the initiator's offer wins.

| Failure | Handling |
|---|---|
| UDP blocked | TURN over TLS/TCP; show the path as relayed |
| Selected relay dies | ICE restart with the second relay; no new identity handshake |
| Mailbox down during a call | Media continues; restarts wait or use a second mailbox |
| M1 or M2 lost | A retries with a new M1, with exponential backoff and jitter |
| B offline | M1 expires after 120 s; offline invitation is out of scope |
| PathBind not received within 10 s, or wrong | No data has flowed; close DTLS and ICE; show an error; do not reuse keys |
| Device restarts | Session keys are gone; start from M1. The last accepted timestamp is persisted |

## 5. Security analysis

### 5.1 Model and assumptions

We argue in the style of a computational reduction, at the level of a **proof sketch**. Assumptions: (A1) X25519 satisfies a gap Diffie-Hellman assumption; (A2) HKDF and HMAC behave as random oracles / pseudorandom functions; (A3) ChaCha20-Poly1305 provides ciphertext integrity and confidentiality with unique nonces; (A4) ephemeral keys are random, secret and erased after use. These sketches are not machine-checked; §5.8 reports a separate symbolic analysis.

### 5.2 Goals and mechanisms

| Goal | Mechanism | Argument |
|---|---|---|
| G1 | Noise KK with pinned keys | Producing M2 or an A→B record needs the matching static key |
| G2 | Sensitive fields only in records | The mailbox has neither static key, so cannot derive record keys |
| G3 | Timestamp, counters, gen, gate | Theorem 1; §5.6 |
| G4 | Authenticated fingerprint and PathBind | Theorem 2 |
| G5 | Equation (8) | Proposition 3 |
| G6 | Restart over the same channel | New path, same identities and policy; old generations rejected |
| G7 | `mac1`, rate limits, candidate cap, relay rules, consent | Proposition 4; §3.7 |

### 5.3 Theorems

**Theorem 1 (late disclosure).** *Let B be honest and let s<sub>A</sub> be uncompromised. If B releases an address or DTLS parameter in a session with ephemeral E<sub>B</sub>, then, except with negligible probability, the holder of s<sub>A</sub> took part in that session after E<sub>B</sub> was created. This holds even if the attacker knows s<sub>B</sub>.*

*Proof sketch.* B releases data only after accepting a record under the A→B key k<sub>1</sub>. By (3), k<sub>1</sub> depends on ck after mixing es, ss, ee and se. Consider an attacker who knows s<sub>B</sub>: it can compute es and ss, and if it chose e<sub>A</sub>, also ee. It cannot compute se = DH(s<sub>A</sub>, E<sub>B</sub>) without s<sub>A</sub> or e<sub>B</sub>. By A1 and A2, an attacker that never queries the oracle on the correct se sees k<sub>1</sub> as random; one that does query it solves a Diffie-Hellman instance. With a random k<sub>1</sub>, producing an accepted record breaks ciphertext integrity (A3). Finally, E<sub>B</sub> is fresh, so records from earlier sessions are under different keys. ∎

*Consequence.* A replayed M1, or an M1 forged with B's stolen key, may obtain M2 but never an address. Both cases are tested in §5.5.

The first offer record thus acts as key confirmation; composing an implicitly authenticated key exchange with confirmation to obtain explicit authentication is studied in [40].

**Theorem 2 (PathBind agreement).** *Suppose A and B are honest, completed the same handshake, and compute (5) over the certificates actually used by their DTLS endpoints. If B accepts A's PathBind for association n, then except with probability about 2<sup>−256</sup> per forgery attempt plus the advantage against A2, A observed the same (fp<sub>A</sub>, fp<sub>B</sub>) in association n.*

*Proof sketch.* By A1 and A2, k<sub>bind</sub> is known only to A and B. The role byte excludes reflection of B's own tag. So an accepted tag was computed by A. The input encoding is injective because all fields have fixed length, hence equal tags imply equal n, fp<sub>A</sub>, fp<sub>B</sub> unless HMAC-SHA256 is broken. ∎

*What it does not give.* If a DTLS stack accepts a certificate **without** checking possession of its private key (one of the cases tested in [25]), matching fingerprints no longer prove who holds the DTLS keys. Assumption §2.2 excludes this; native stacks could instead bind a DTLS exporter value.

**Proposition 3 (policy cannot be lowered).** The maximum over a total order is commutative, so honest peers compute the same value from (8). Both inputs are covered by the handshake AEADs, so changing either makes the handshake fail (A3). An honest peer checks (8) before every candidate it sends. ∎ A dishonest contact can still reveal *its own* address; no protocol can prevent that.

**Proposition 4 (guessing and collision bounds).** For an attacker without k<sub>pair</sub>, each forged M1 passes `mac1` with probability 2<sup>−128</sup>, so after q attempts the chance is at most q·2<sup>−128</sup> (A2). A *replayed* genuine M1 does pass `mac1` and costs B two Diffie-Hellman operations before the timestamp rejects it; rate limits must cover this. For N random-looking 128-bit tags, the collision probability is at most

<div class="eq">Pr[collision] ≤ N(N − 1) / 2<sup>129</sup><span>(9)</span></div>

For N = 2<sup>40</sup> active tags this is below 2<sup>−49</sup>. A collision causes a misdelivery that then fails `mac1`, not a security breach.

### 5.4 Attacks considered

- **Signaling man-in-the-middle:** defeated by G1 and G2.
- **Unknown key-share and session splicing** [10]: both identities and both ephemerals are in the transcript; certificates are not reused.
- **Call-to-learn-the-IP:** a stranger fails `mac1`. A contact learns only what policy allows, and only after B accepts.
- **Implementation skips the fingerprint check** [25]: PathBind fails before any data flows (Theorem 2), provided it reads the certificate in use.
- **Forced relaying:** blocking UDP can push a call onto a relay. Content stays protected and the user interface shows the change.
- **Later key compromise:** records keep forward secrecy as in §3.2; DTLS keys are separate and ephemeral.

### 5.5 Prototype tests

We implemented the signaling layer in Python with the `cryptography` library and played a hostile mailbox against it. All 18 cases behaved as specified:

| Case | Result |
|---|---|
| Normal exchange (control) | Offer and answer delivered |
| Impostor initiator; M1 redirected to an impostor; bit flip in M1 | Rejected at `mac1` |
| M1 forged with B's leaked static key | M1 accepted (expected, source level 1); nothing disclosed |
| Immediate retry of M1 (control) | Accepted |
| Bit flip in M2; bit flip in an encrypted offer | Authentication failure |
| Replay of M1; M1 delayed 10 minutes | Rejected as replayed / stale |
| Replay of M1 after the responder lost its cache | No candidate could be disclosed |
| Record replayed; reflected; spliced from an older session | Rejected |
| Delayed candidate from before an ICE restart | Rejected as stale |
| Host candidate under `relay-only`; candidate before liveness | Refused by sender |
| Wrong DTLS certificate at PathBind | Mismatch |

### 5.6 Exhaustive exploration of attacker schedules

Hand-written tests only try the orders their author thinks of. We therefore enumerated **every** sequence of length 1 to 6 over nine actions against the responder: genuine offer and candidate in generations 0 and 1, a forbidden host candidate from a modified peer, a spliced record, a bit-flipped record, a reflected record, and "B tries to disclose".

<div class="eq">Σ<sub>k=1..6</sub> 9<sup>k</sup> = 597,870 schedules<span>(10)</span></div>

After every step we asserted: (I1) no disclosure before a genuine offer; (I2) no forged, spliced, reflected or forbidden record accepted; (I3) no record accepted twice; (I4) generations never go backwards. **No schedule violated them.**

The run did expose a **progress bug**: a genuine candidate delivered before the offer was rejected *and* its counter marked used, so redelivery failed. An attacker who reordered messages could thereby delete candidates. We fixed the code to consume a counter only after the record is accepted, and re-ran both suites. This is bounded testing of the responder only, with one copy of each message; the initiator was not explored. It is not formal verification.

### 5.7 What remains exposed

- The mailbox sees IP addresses, timing, sizes and shared tags, so it can infer who contacts whom. A device subscribes to all its contacts' tags together, which links tags across hourly rotations. Hiding this needs the stronger systems surveyed in [41].
- **Tags are not forward-secret:** k_pair is static, so a later key compromise links logged tags to the pair. Ratcheting k_pair per period, as in Alpenhorn [37], would fix this; we have not designed the resynchronisation.
- A TURN relay sees client addresses, volume and duration. A direct peer sees what its policy allows.
- WebRTC traffic is fingerprintable on the wire [42]; the protocol is not censorship-resistant.
- Any party able to drop packets can deny service.
- One key per device means re-pairing after loss; groups and multi-device use need more design.
- Reusing the static-static secret for tags and `mac1`, and deriving k<sub>bind</sub> from ck, go beyond plain Noise and have **not been formally analysed**.
- The prototype keeps one session per peer object, so a new accepted M1 (including one forged with B's stolen key) locks disclosure on the old one; production code needs separate state per session.
- A stolen s<sub>A</sub> allows impersonation of A; a stolen s<sub>B</sub> exposes M1 contents (timestamp and policy).
- X25519 offers no protection against a future quantum attacker who records traffic now.

### 5.8 Machine-checked symbolic analysis

We modelled the handshake, the disclosure gate and PathBind in ProVerif 2.05 [43]. The model is symbolic: cryptography is perfect and Diffie-Hellman is reduced to the single commutation dh(pk(x), y) = dh(pk(y), x). **DTLS is deliberately broken in the model:** the attacker chooses which certificate each side believes it saw, so agreement must come from PathBind alone. B also serves a second, hostile contact in the no-compromise case. Timestamps, counters, tags and ICE restarts are not modelled, so no result relies on replay caches. Disclosure, answer acceptance and both PathBind acceptances were each checked to be reachable, so no property holds merely because the protocol never runs.

PVTABLE

**Reading the table.**

- With no key stolen, all six properties hold.
- With both static keys stolen *after* a session, both addresses from that session stay secret (forward secrecy).
- With A's key stolen, the model finds that B can be made to disclose to the attacker. This is expected, since Theorem 1 assumes s<sub>A</sub> is safe, and it shows the model can find attacks.
- With B's key stolen, every query stopped without a result within the 16 GB memory and 420 s limits. **Theorem 1's resistance to a stolen s<sub>B</sub> is therefore supported only by the proof sketch and the prototype test, not machine-checked.**
- "Not run" cells were not attempted. Compromise runs omit the hostile third contact.

A first version of this model hid certificates from the attacker, which made PathBind unreachable and its two "true" results meaningless. The reachability queries caught this.

## 6. Feasibility and tradeoffs

### 6.1 Testbed

We built the topology *A — NAT — router — NAT — B*, plus a server for reflection, mailbox and relay, in Linux network namespaces (kernel 7.2.15) with nftables NAT and `netem` one-way delays of 5 ms (host–NAT), 10 ms (NAT–router) and 20 ms (router–server). The peers run the real TetherICE handshake, records and PathBind, with raw UDP hole punching and peer-reflexive learning. **It does not run ICE, DTLS or TURN**, uses placeholder fingerprints, and has no packet loss.

| Lab label | nftables configuration | RFC 4787 behaviour intended |
|---|---|---|
| full-cone | masquerade out, forward all inbound UDP to the host | Endpoint-independent mapping and filtering |
| port-restricted | `masquerade` | Port-preserving mapping; address-and-port-dependent filtering |
| symmetric | `masquerade fully-random` | Endpoint-dependent mapping |

### 6.2 NAT traversal results

**Prediction.** With peer-reflexive learning, punching succeeds if either side is full-cone (it accepts the other's packet from any source, revealing the true mapping), or if both are port-restricted (both mappings are the advertised ones). A symmetric side paired with a port-restricted or symmetric side sends from a port the other filter does not expect. So six of nine pairings should succeed.

<figure><img src="chart-matrix.svg"><figcaption>Figure 6. Measured hole-punching success, 100 trials per cell (1,800 trials in total).</figcaption></figure>

With the input-drop rule the results match the prediction (every succeeding cell 100/100, every failing cell 0/100). We ran the whole experiment twice; the only difference in success counts was one failed trial in one cell of the first run. **Without it, two port-restricted NATs never connected.** Our explanation, consistent with how Linux connection tracking works, is that a peer's early packet creates a flow entry for the NAT box itself, which then collides with the host's outbound mapping and forces a different port. We did not inspect conntrack tables to confirm this. The practical lesson holds either way: a testbed, or a home-made NAT, can report false failures depending on one firewall rule. These are emulated NATs and say nothing about how common each type is on the internet.

### 6.3 Setup latency and relay delay

A one-way trip between peers through the mailbox crosses 5 + 10 + 20 ms twice, that is 70 ms. Cleartext signaling needs two such flights before both sides can probe; TetherICE needs four, then adds one 30 ms direct one-way trip (5 + 10 + 10 + 5) to deliver PathBind, which the baseline does not have. The expected extra cost is therefore

<div class="eq">ΔT ≈ 2 × 70 ms (one signaling round trip) + 30 ms (PathBind) = 170 ms<span>(11)</span></div>

<figure><img src="chart-timing.svg"><figcaption>Figure 7. Left: setup time over 200 trials each, both NATs full-cone; the TetherICE curve includes PathBind, the baseline does not. Right: median round-trip time over 100 pings.</figcaption></figure>

SETUPTABLE

The relayed path is longer because every packet detours through the server. The numbers follow from the delays we configured; they show that the implementation behaves as the model says, not what real networks will give.

**Computation and size.** On an Intel i5-14400F with Python 3.14, the handshake took a median of about 0.4 ms for both sides (500 runs, no network). M1 is 105 bytes, M2 68 bytes and one candidate record about 111 bytes, each plus the 16-byte tag. Round trips, not cryptography, dominate.

**Fallback to the relay.** We then let a failed direct attempt actually fall back: relay probes start in parallel after 300 ms, and PathBind runs over whichever path answers (50 trials per NAT pairing, input-drop rule on).

| NAT pairing | Connected | Path used | Median setup |
|---|---|---|---|
| Six pairings where punching works | 300/300 | direct | 331–402 ms |
| port-restricted ↔ symmetric (both orders) | 100/100 | relay | 613 ms |
| symmetric ↔ symmetric | 50/50 | relay | 616 ms |

All **450 of 450** calls connected. Falling back cost roughly 210–285 ms over a direct setup, mostly the 300 ms wait we chose; real ICE checks relay pairs from the start and would not wait. The relay here is our own UDP forwarder, not TURN.

### 6.4 Test with a real ICE and DTLS stack

We put the TetherICE prototype in front of aiortc 1.17.2 [44], which implements ICE (through aioice), DTLS and SCTP data channels. Offer and answer travelled only inside TetherICE records, and PathBind ran over the real data channel using fingerprints computed from the certificates DTLS actually used. Both peers ran in one isolated network namespace with host candidates only.

| Test | Result |
|---|---|
| 50 complete calls with PathBind | 50/50 bound; median 42 ms, 95th percentile 44 ms (no added network delay) |
| Offer or answer record carrying real SDP | 1009 bytes each |
| Signaled fingerprint rewritten, library check on | Connection failed |
| Encrypted offer record modified | Rejected |
| Man in the middle on two DTLS legs, each peer holding the other's real fingerprint; library check **on** | Refused on both legs |
| The same, library check **disabled**; the attacker forwards A's PathBind to B | Both legs connected; **PathBind rejected** |

The last two rows model the class of flaw reported in [25]: an implementation that does not enforce the signaled fingerprint. We disabled the check artificially; this is not a vulnerability in aiortc.

### 6.5 Relay capacity and cost

For a call with bitrate r in each direction, a relay forwarding both directions sends

<div class="eq">V = 2 · r · t / 8  bytes<span>(12)</span></div>

At r = 2.5 Mbit/s for one hour, V = 2.25 GB. If a fraction p of N call-hours is relayed, the expected egress is p·N·V.

<figure><img src="chart-cost.svg"><figcaption>Figure 8. Relay egress from equation (12). This is a model, not a measurement; p depends on the user population.</figcaption></figure>

### 6.6 Implementation and compatibility

- **Native clients:** a Noise library (verified implementations exist [39]), any ICE/DTLS stack, and a TURN server such as coturn [20].
- **Browsers:** `RTCPeerConnection` already provides ICE, DTLS, fingerprint enforcement and restarts. Compatibility data lists X25519 key import, export and bit derivation in WebCrypto from Chrome 133 and Safari 17, and Firefox added X25519 in version 130 [35]. ChaCha20-Poly1305 needs an audited library, or use the AES-GCM Noise suite. JavaScript cannot set the RFC 8844 extensions, so browsers rely on fingerprints and PathBind.
- **Servers:** a mailbox is a publish/subscribe queue with short expiry. STUN and TURN are unchanged.
- **Deployment order:** (1) pairing and key storage; (2) encrypted signaling; (3) PathBind; (4) policies and second relay. Mixed old and new clients must not silently fall back to cleartext signaling.

### 6.7 Alternatives

| Option | Strength | Why not chosen here |
|---|---|---|
| TLS to a trusted signaling server | Simplest | The server can substitute fingerprints |
| WebRTC identity provider [9] | Works at first contact | Adds a trusted party; little adoption; attacks identified [38] |
| Spoken short code per call [29] | No prior pairing | Needs user action on every new key |
| Existing end-to-end messenger [28] | Mature identity | Preferable if one exists; we target applications without it |
| Noise IK | Caller need not be pinned by the callee | We want unknown callers dropped before any disclosure |
| Offer inside M1 | One round trip faster | M1 is replayable and lacks forward secrecy |
| WireGuard tunnel [23] | Proven for VPNs [33][34] | Different data plane; not usable from a browser |
| Always relay | Hides addresses; predictable | Highest cost and delay; offered as `relay-only` |

### 6.8 Remaining evaluation plan

Not yet done: (1) ICE across NATs with coturn, including carrier-grade double NAT, blocked UDP and packet loss; (2) comparison with plain WebRTC for success rate and time to first authenticated byte; (3) interruption time when a relay is killed or an interface changes mid-call; (4) parser fuzzing and a scan of the relay for forbidden ranges; (5) extending the formal model to replay state, tags and restarts, and finishing the compromise cases; (6) packet capture under `relay-only` to confirm no direct address leaks. **Success criteria:** connectivity within 1 percentage point of plain WebRTC, no accepted attack case, no address leak under `relay-only`, and added setup time close to one signaling round trip.

## 7. References

1. A. Keranen, C. Holmberg, J. Rosenberg. *Interactive Connectivity Establishment (ICE).* RFC 8445, 2018.
2. M. Petit-Huguenin et al. *Session Traversal Utilities for NAT (STUN).* RFC 8489, 2020.
3. T. Reddy et al. *Traversal Using Relays around NAT (TURN).* RFC 8656, 2020.
4. E. Ivov, J. Uberti, P. Saint-Andre. *Trickle ICE.* RFC 8838, 2021.
5. M. Petit-Huguenin et al. *SDP Offer/Answer Procedures for ICE.* RFC 8839, 2021.
6. J. Lennox, C. Holmberg. *Connection-Oriented Media Transport over TLS in SDP.* RFC 8122, 2017.
7. C. Holmberg, R. Shpount. *SDP Offer/Answer Considerations for DTLS and TLS.* RFC 8842, 2021.
8. E. Rescorla. *Security Considerations for WebRTC.* RFC 8826, 2021.
9. E. Rescorla. *WebRTC Security Architecture.* RFC 8827, 2021.
10. M. Thomson, E. Rescorla. *Unknown Key-Share Attacks on Uses of TLS with SDP.* RFC 8844, 2021.
11. D. McGrew, E. Rescorla. *DTLS Extension to Establish Keys for SRTP.* RFC 5764, 2010.
12. E. Rescorla, H. Tschofenig, N. Modadugu. *DTLS 1.3.* RFC 9147, 2022.
13. F. Audet, C. Jennings. *NAT Behavioral Requirements for Unicast UDP.* RFC 4787, 2007.
14. J. Uberti, G. Shieh. *WebRTC IP Address Handling Requirements.* RFC 8828, 2021.
15. T. Reddy et al. *STUN Extension for Third-Party Authorization.* RFC 7635, 2015.
16. M. Perumal et al. *STUN Usage for Consent Freshness.* RFC 7675, 2015.
17. T. Perrin. *The Noise Protocol Framework*, revision 34. <https://noiseprotocol.org/noise.html>
18. B. Ford, P. Srisuresh, D. Kegel. *Peer-to-Peer Communication Across Network Address Translators.* USENIX Annual Technical Conference, 2005.
19. J. Uberti. *A REST API for Access to TURN Services.* draft-uberti-behave-turn-rest-00 (expired), 2013.
20. coturn project. <https://github.com/coturn/coturn>
21. Enable Security. *How we abused Slack's TURN servers to gain access to internal services.* 2020. <https://www.enablesecurity.com/blog/slack-webrtc-turn-compromise-and-bug-bounty/>
22. D. Trautwein, C. Ihle, M. Schubotz, B. Gipp. *Challenging Tribal Knowledge: Large Scale Measurement Campaign on Decentralized NAT Traversal.* arXiv:2510.27500, 2025.
23. J. A. Donenfeld. *WireGuard: Next Generation Kernel Network Tunnel.* NDSS, 2017.
24. G. Halkes, J. Pouwelse. *UDP NAT and Firewall Puncturing in the Wild.* IFIP Networking, 2011.
25. M. Bach, V. Karadžić, L. Knittel, R. Merget, J. P. Degabriele. *Analyzing the WebRTC Ecosystem and Breaking Authentication in DTLS-SRTP.* 35th USENIX Security Symposium, 2026. <https://eprint.iacr.org/2026/584>
26. N. M. Al-Fannah. *One Leak Will Sink a Ship: WebRTC IP Address Leaks.* arXiv:1709.05395, 2017.
27. A. F. K. Koysha, A. Boyaci, R. Akdeniz. *WebRTC Metadata and IP Leakage in Modern Browsers: A Cross-Platform Measurement Study.* arXiv:2510.16168, 2025.
28. Signal. *Video calls for Signal now in public beta.* 14 February 2017. <https://signal.org/blog/signal-video-calls-beta/>
29. P. Zimmermann, A. Johnston, J. Callas. *ZRTP: Media Path Key Agreement for Unicast Secure RTP.* RFC 6189, 2011.
30. N. Kobeissi, G. Nicolas, K. Bhargavan. *Noise Explorer: Fully Automated Modeling and Verification for Arbitrary Noise Protocols.* IEEE EuroS&P, 2019.
31. B. Dowling, P. Rösler, J. Schwenk. *Flexible Authenticated and Confidential Channel Establishment (fACCE): Analyzing the Noise Protocol Framework.* PKC, 2020.
32. G. Girol, L. Hirschi, R. Sasse, D. Jackson, C. Cremers, D. Basin. *A Spectral Analysis of Noise.* 29th USENIX Security Symposium, 2020.
33. B. Dowling, K. G. Paterson. *A Cryptographic Analysis of the WireGuard Protocol.* ACNS, 2018.
34. B. Lipp, B. Blanchet, K. Bhargavan. *A Mechanised Cryptographic Proof of the WireGuard Virtual Private Network Protocol.* IEEE EuroS&P, 2019.
35. Browser compatibility data for X25519 in SubtleCrypto: <https://caniuse.com/mdn-api_subtlecrypto_derivebits_x25519>; Mozilla bug 1904836.
36. Tailscale. *Package disco* documentation. <https://pkg.go.dev/tailscale.com/disco>
37. D. Lazar, N. Zeldovich. *Alpenhorn: Bootstrapping Secure Communication without Leaking Metadata.* OSDI, 2016.
38. W. De Groef, D. Subramanian, M. Johns, F. Piessens, L. Desmet. *Ensuring endpoint authenticity in WebRTC peer-to-peer communication.* ACM SAC, 2016.
39. S. Ho, J. Protzenko, A. Bichhawat, K. Bhargavan. *Noise\*: A Library of Verified High-Performance Secure Channel Protocol Implementations.* IEEE S&P, 2022.
40. C. Delpech de Saint Guilhem, M. Fischlin, B. Warinschi. *Authentication in Key-Exchange: Definitions, Relations and Composition.* IEEE CSF, 2020.
41. S. Sasy, I. Goldberg. *SoK: Metadata-Protecting Communication Systems.* PoPETs, 2024.
42. D. Fifield, M. Gil Epner. *Fingerprintability of WebRTC.* arXiv:1605.08805, 2016.

43. B. Blanchet. *An Efficient Cryptographic Protocol Verifier Based on Prolog Rules.* IEEE CSFW, 2001. Tool: <https://proverif.inria.fr/>
44. aiortc project. <https://github.com/aiortc/aiortc>

All figures, charts and tables are original to this report. Data taken from other works is cited where used.

<h2 style="break-before: page">Appendix A: reproducing our results</h2>

| File | Purpose | Command |
|---|---|---|
| `tetherice.py` | Protocol logic | (imported) |
| `test_attacks.py` | 18 attack and control cases, sizes, timing | `python3 test_attacks.py` |
| `explore.py` | 597,870 schedules | `python3 explore.py 6` |
| `icetest.py` | Real ICE/DTLS tests (needs aiortc) | see file header |
| `verify.py`, `verify_leaks.py` | ProVerif models (needs ProVerif 2.05) | `python3 verify.py`, `python3 verify_leaks.py` |
| `fallback.py` | Direct-to-relay fallback | `unshare -Urn --mount python3 fallback.py` |
| `natlab.py` | NAT lab (Linux, unprivileged namespaces) | `unshare -Urn --mount python3 natlab.py 100` |

The code that decides whether anything sensitive leaves a peer or is accepted by it, abridged from `tetherice.py`:

```python
def disclose(self, kind, gen, body):
    if not self.confirmed:          # set only by a valid M2 (A) or first record (B)
        raise Reject("no disclosure before the peer proves liveness")
    if kind == "candidate" and not self.allowed(body["typ"]):
        raise Reject("local policy forbids this candidate")
    return self.seal(kind, gen, body)

def open(self, rec):
    n = struct.unpack("<Q", rec[:8])[0]
    data = ChaCha20Poly1305(self.recv_k).decrypt(nonce(n), rec[8:], self.h)  # or Reject
    if n in self.seen:        raise Reject("replayed record")
    m = json.loads(data)
    if not self.confirmed:
        if m["t"] != "offer": raise Reject("first record must be the offer")  # counter kept free
        self.confirmed = True
    self.seen.add(n)
    if m["gen"] < self.gen:   raise Reject("stale ICE generation")
    self.gen = m["gen"]
    if m["t"] == "candidate" and not self.allowed(m["b"]["typ"]):
        raise Reject("candidate type forbidden by effective policy")
    return m
```

The prototype omits the rendezvous tag derivation, rate limits, candidate cap, the holding queue of §4.3, restart glare handling, the data gate and `raddr` blanking; none of these was tested.

## Appendix B: sources behind key claims

| Claim | Source |
|---|---|
| Noise KK payload levels 1/2, 2/4, 2/5 | [17] §7.7 table |
| Candidate and pair priority formulas; 100-pair default | [1] §5.1.2, §6.1.2 |
| 30 s consent expiry; 0.8–1.2 randomisation | [16] §5.1 |
| 10 min allocation, 5 min permission | [3] |
| 19 of 33 media servers; 9 exploitable; fingerprint overwrite; ICE pair left active | [25] |
| 64% and over 80% | [24] abstract |
| 70% ± 7.1% | [22] |
| Signaling over the Signal Protocol channel | [28] |
| All lab, test and timing numbers | Our own runs (Appendix A) |
