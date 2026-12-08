# TetherICE

**Secure signaling across NAT traversal and relay fallback**
G Tarun Kumar · [ORCID 0009-0006-6372-9386](https://orcid.org/0009-0006-6372-9386) · 2026

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24969256.svg)](https://doi.org/10.5281/zenodo.24969256)

📄 [Read the full report (PDF)](TetherICE-technical-report.pdf) · 📝 [Blog post](https://dev.to/poa8534crypto/i-put-an-extra-lock-on-webrtc-signaling-and-here-is-what-broke-along-the-way-48dk)

*A research prototype and technical report. Not peer reviewed, not production code.*

## What it is about

When two devices behind home routers want to talk (a call, a file transfer), they first swap addresses and keys through a **signaling server**, then connect directly or through a **relay**. The encrypted channel that follows trusts a certificate fingerprint that passed through that server. A dishonest or hacked server can try to swap it and sit in the middle.

TetherICE removes that trust for people who already know each other's keys. It keeps the standard parts (ICE, STUN, TURN, DTLS) and wraps their setup messages in a Noise KK handshake.

## The question

> Can two known peers connect across NATs and relays without trusting the signaling server, without leaking their addresses too early, and without changing the standard connection stack?

## The idea

| Rule | What it protects |
|---|---|
| Setup messages travel encrypted end to end | The server cannot read or swap them |
| The person being called reveals no address until the caller proves they are really there | IP address privacy |
| The stricter of the two privacy settings always wins | No silent downgrade |
| **PathBind:** check the certificates actually in use before any data flows | Man in the middle, including broken certificate checks |

None of the cryptography is new. The contribution is how the pieces are combined, and the report lists the closest earlier work.

## What was predicted and found

| Test | Result |
|---|---|
| Prediction: direct connection should work in 6 of 9 NAT pairings | Confirmed in a Linux NAT lab, 100 trials per pairing |
| Same lab without one firewall rule | Only 5 of 9 worked |
| Relay fallback | 450 of 450 calls connected |
| Cost | About one extra signaling round trip at setup |
| 18 attack and control cases | All behaved as expected |
| All 597,870 attacker message orderings up to length 6 | No safety property broken; one bug found and fixed |
| Real ICE and DTLS library | 50 of 50 calls worked; PathBind stopped a man in the middle with the library's own check switched off |
| ProVerif formal analysis, no keys stolen | Main secrecy and agreement properties hold |

## What it does not show

- Nothing was tested on the public internet, with a real TURN server, or with ICE across NATs.
- Several stolen-key proofs did not finish.
- Peers must already have each other's keys.
- The server can still see who is contacting whom.

## Run it

| Command | Needs |
|---|---|
| `python3 test_attacks.py` | `cryptography` |
| `python3 explore.py 6` | `cryptography` |
| `unshare -Urn --mount python3 natlab.py 100` | Linux |
| `unshare -Urn --mount python3 fallback.py` | Linux |
| `icetest.py` (see file header) | `aiortc` |
| `python3 verify.py` | ProVerif 2.05 at `deps/pv-src/proverif`; run under a memory limit |

## References

<details>
<summary>All references used in the report</summary>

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

</details>

## Cite

G Tarun Kumar. *TetherICE: signaling that stays authenticated from the first message to the relayed path.* Technical report, Zenodo, 2026. https://doi.org/10.5281/zenodo.24969256

## Licence

Code: MIT. Report text and figures: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

---

<sub>How it was made: generative AI (Anthropic's Claude) was used substantially, including topic selection, design, code, experiments and writing. The author is responsible for the content.</sub>
