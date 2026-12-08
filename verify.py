#!/usr/bin/env python3
"""Generate and run the ProVerif models of TetherICE. Run: python3 verify.py

Symbolic (Dolev-Yao) model with perfect cryptography. DTLS is deliberately
broken: the attacker chooses which certificate each side "actually sees", so
PathBind must provide agreement on its own. Timestamps, counters, tags and ICE
restarts are NOT modelled (so replay protection is not relied upon).
"""
import concurrent.futures, pathlib, subprocess, time

ROOT = pathlib.Path(__file__).resolve().parent
PV = ROOT / "deps" / "pv-src" / "proverif"

MODEL = r'''
set attacker = active.
free c: channel.
type G. type scalar. type key.
fun pk(scalar): G.
fun dh(G, scalar): G.
equation forall x: scalar, y: scalar; dh(pk(x), y) = dh(pk(y), x).

fun ck(key, G): key.        (* chaining key after MixKey *)
fun ek(key, G): key.        (* cipher key after MixKey *)
fun kAB(key): key.
fun kBA(key): key.
fun kbind(key, bitstring): key.
fun kpair(G): key.
fun hs(bitstring): bitstring.
fun mac(key, bitstring): bitstring.
fun enc(key, bitstring, bitstring): bitstring.
reduc forall k: key, ad: bitstring, m: bitstring; dec(k, ad, enc(k, ad, m)) = m.

const ck0: key [data].
const mac1L, offerL, answerL, roleA, roleB, policy, dummy: bitstring.
free addrA, addrB: bitstring [private].

event AOffer(bitstring).                         (* A, session h, sends its offer *)
event BDisclose(bitstring).                      (* B releases its address for A *)
event BAnswer(bitstring).
event AAcceptAnswer(bitstring).
event ABind(bitstring, bitstring, bitstring).
event BBind(bitstring, bitstring, bitstring).
event AOpen(bitstring, bitstring, bitstring).    (* A accepted B's PathBind *)
event BOpen(bitstring, bitstring, bitstring).

QUERIES

let A(sa: scalar, SB: G) =
  new ea: scalar;
  let SA = pk(sa) in let EA = pk(ea) in
  let h0 = hs((SA, SB, EA)) in
  let es = dh(SB, ea) in let ss = dh(SB, sa) in
  let ck1 = ck(ck0, es) in let ck2 = ck(ck1, ss) in
  let c1 = enc(ek(ck1, ss), h0, policy) in
  out(c, (EA, c1, mac(kpair(dh(SB, sa)), (mac1L, EA, c1))));
  in(c, (EB: G, c2: bitstring));
  let ee = dh(EB, ea) in let se = dh(EB, sa) in
  let ck3 = ck(ck2, ee) in let ck4 = ck(ck3, se) in
  let h1 = hs((h0, c1, EB)) in
  let p = dec(ek(ck3, se), h1, c2) in
  let h = hs((h1, c2)) in
  new certA: scalar; let fpA = hs((pk(certA), dummy)) in
  out(c, fpA);                                   (* certificates are public in DTLS *)
  event AOffer(h);
  out(c, enc(kAB(ck4), h, (offerL, fpA, addrA)));
  in(c, r: bitstring);
  let (=answerL, fpBsig: bitstring, ab: bitstring) = dec(kBA(ck4), h, r) in
  event AAcceptAnswer(h);
  in(c, seen: bitstring);                        (* broken DTLS: any certificate *)
  event ABind(h, fpA, seen);
  out(c, mac(kbind(ck4, h), (roleA, fpA, seen)));
  in(c, t: bitstring);
  if t = mac(kbind(ck4, h), (roleB, fpA, seen)) then event AOpen(h, fpA, seen).

let B(sb: scalar, SP: G, secretAddr: bitstring, honest: bool) =
  in(c, (EA: G, c1: bitstring, m1: bitstring));
  let SB = pk(sb) in
  if m1 = mac(kpair(dh(SP, sb)), (mac1L, EA, c1)) then
  let h0 = hs((SP, SB, EA)) in
  let es = dh(EA, sb) in let ss = dh(SP, sb) in
  let ck1 = ck(ck0, es) in let ck2 = ck(ck1, ss) in
  let p = dec(ek(ck1, ss), h0, c1) in
  new eb: scalar; let EB = pk(eb) in
  let ee = dh(EA, eb) in let se = dh(SP, eb) in
  let ck3 = ck(ck2, ee) in let ck4 = ck(ck3, se) in
  let h1 = hs((h0, c1, EB)) in
  let c2 = enc(ek(ck3, se), h1, policy) in
  let h = hs((h1, c2)) in
  out(c, (EB, c2));
  in(c, r: bitstring);                           (* disclosure gate *)
  let (=offerL, fpAsig: bitstring, aa: bitstring) = dec(kAB(ck4), h, r) in
  new certB: scalar; let fpB = hs((pk(certB), dummy)) in
  out(c, fpB);
  if honest then (
    event BDisclose(h);
    event BAnswer(h);
    out(c, enc(kBA(ck4), h, (answerL, fpB, secretAddr)));
    in(c, seen: bitstring);
    event BBind(h, seen, fpB);
    out(c, mac(kbind(ck4, h), (roleB, seen, fpB)));
    in(c, t: bitstring);
    if t = mac(kbind(ck4, h), (roleA, seen, fpB)) then event BOpen(h, seen, fpB)
  ) else
    out(c, enc(kBA(ck4), h, (answerL, fpB, dummy))).

process
  new sa: scalar; new sb: scalar; new sm: scalar;
  let SA = pk(sa) in let SB = pk(sb) in let SM = pk(sm) in
  out(c, (SA, SB, SM, sm));                      (* sm: a hostile contact of B *)
  ( (!A(sa, SB)) | (!B(sb, SA, addrB, true)) | (!B(sb, SM, dummy, false)) LEAK )
'''

SECRECY = ["query attacker(addrB).", "query attacker(addrA)."]
AUTH = ["query h: bitstring; inj-event(BDisclose(h)) ==> inj-event(AOffer(h)).",
        "query h: bitstring; inj-event(AAcceptAnswer(h)) ==> inj-event(BAnswer(h)).",
        "query h: bitstring, x: bitstring, y: bitstring; event(BOpen(h, x, y)) ==> event(ABind(h, x, y)).",
        "query h: bitstring, x: bitstring, y: bitstring; event(AOpen(h, x, y)) ==> event(BBind(h, x, y))."]
# reachability sanity check: these MUST come out "false" (= the event can happen)
REACH = ["query h: bitstring; event(BDisclose(h)).", "query h: bitstring; event(AAcceptAnswer(h)).",
         "query h: bitstring, x: bitstring, y: bitstring; event(AOpen(h, x, y)).",
         "query h: bitstring, x: bitstring, y: bitstring; event(BOpen(h, x, y))."]

SCENARIOS = [
    ("none", "No key compromised", ""),
    ("skB", "B's static key stolen from the start", "| out(c, sb)"),
    ("skA", "A's static key stolen from the start", "| out(c, sa)"),
    ("later", "Both static keys stolen after the session", "| (phase 1; out(c, (sa, sb)))"),
]
NAMES = ["B's address stays secret", "A's address stays secret", "Late disclosure (B releases only after A took part)",
         "A's accepted answer came from B", "PathBind agreement at B", "PathBind agreement at A"]

if __name__ == "__main__":
    out_dir = ROOT / "proverif"
    out_dir.mkdir(exist_ok=True)
    for tag, title, leak in SCENARIOS:
        # one ProVerif run per query keeps results unambiguous
        queries = SECRECY + AUTH + (REACH if tag == "none" else [])
        print(f"== {title}", flush=True)
        def one(item):
            i, q = item
            f = out_dir / f"{tag}_{i + 1}.pv"
            f.write_text(MODEL.replace("QUERIES", q).replace("LEAK", leak))
            t = time.time()
            try:
                r = subprocess.run([str(PV), str(f)], capture_output=True, text=True, timeout=400).stdout
                lines = [l for l in r.splitlines() if l.startswith("RESULT")]
                res = " ".join(lines) if lines else "NO RESULT: " + r[-300:]
            except subprocess.TimeoutExpired:
                res = "TIMEOUT"
            name = NAMES[i] if i < len(NAMES) else "reachability (must be false)"
            return f"{i + 1}. {name}: {res}  [{time.time() - t:.1f}s]"

        with concurrent.futures.ThreadPoolExecutor(10) as pool:
            for line in pool.map(one, enumerate(queries)):
                print(line, flush=True)
