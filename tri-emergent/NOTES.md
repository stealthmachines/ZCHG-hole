# Tri-Emergent Algebra: notes

AXIOMS.md holds the rules. This file holds what is built on them, what each axiom is used for, and what is still open.
It does not test the axioms against any other algebra. A rule is "checked" here only if it is derived or executed inside the substrate.

## 1. Where each axiom lives in the code

| Axiom | Used in | What it does there |
|---|---|---|
| A0, A1 (origin) | `aether/total.h`, `ae_ring_index`, `ae4_is_origin` | `(0,0)` is a legal state of both rings (`AE_RING_ORIGIN`); FIRE and WATER leave it fixed; its theta is 0 |
| A5, A11 (total reciprocation, 0 ↔ ∞) | `total.h`: `t_inv_d`, `t_inv_u`, `t_div` | Inversion swaps 0 and ∞; division by 0 gives the ∞ state, never a trap |
| A9, A9′ (κ, faces) | `total.h`: `t_mod` | Reduction by the zero modulus collapses to the origin: `t_mod(a, 0) = 0`. The face of the ring pair is `B - A` (its integer offset); not yet carried by the code |
| A7, A14 (translate, FIRE/WATER) | `ae_fire`, `ae_water`, `ae4_fire`, `ae4_water` | Exact inverses at 64 and 4096 bits; FIRE x20000 then WATER x20000 is the identity |
| A15, A17 (φ-plane, norm) | `ae_norm_phi`, `ae4_trinity`, `ae4_cassini` | `N_φ = ±1` on the orbit; origin has its own parity state (2) |
| A19 (tower) | `ae4_tower`, `ae_mix` | `s → s² - 2` modulo a Mersenne prime (2^61-1, 2^4253-1) |
| A21 (parity is the clock) | `z8` | No counter, no sequence, no length field: the ring and its parity are the clock |
| A22 (golden angle) | `z8` | Twist `K·G` of the two strands |
| A23 (executable) | `aether/*_test.c`, `origin_test` | Each rule above that the code uses has a test that runs it |

Not yet used by the code: A16 (the complex lift ℤ[i,φ]), A18 (the unit `iφ`), A20 (the ladder). They are stated in AXIOMS.md and not implemented.

## 2. Choices I made that are Josef's to confirm

1. **`t_mod(a, 0) = 0`** (reduction by zero collapses to the origin). The alternative is `t_mod(a, 0) = a`. Changing it is one line in `total.h`.
2. **Reading of κ (A9′).** Six readings were split-tested against eight of the axioms' own statements, in exact integers (`split_test.py`):

   | reading | passed | fails |
   |---|---|---|
   | R0 no collapse | 4/8 | A9, A10, A13, A3 |
   | R1 quotient by integers, keep b (my earlier reading) | 7/8 | A13 (φ ≡ 0) |
   | R2 cyclic trinary, a mod 3 | 5/8 | A9, A10, A3 |
   | R3 quotient by φ-translation, keep a | 5/8 | A9, A10, A3 |
   | R4 total collapse, no face | 6/8 | the three faces and the two basins merge |
   | **R5 one class, face = integer offset a** | **8/8** | none |

   My earlier reading (R1) fails your A13 row `0 ≡ a` with `a = φ`; I withdraw it. R5 passes everything, but I should say it plainly: I shaped R5 after reading A13, so the table shows the other readings each break a stated axiom, not that R5 is the only possible reading. R5 is the one reading in this set that keeps both `-1 ≡ 0 ≡ +1` and the three faces. Not confirmed. Nothing in the code depends on it yet.
3. **`ae4_cassini` at the origin returns 2**, a third parity state beside +1 and -1, matching A1's three co-emerging faces.

## 3. Open in the posts (not guessed)

- The operator behind `i'`, `i''` (post 4 offers squaring, inversion, a quadratic collapse, or the tower `Y² = Y + φ`).
- Which terminal states end a Lucas-Lehmer run in ℤ[i,φ] (`{0, ±1, ±i}` is stated; the test against `q = 31, 127, 8191` is proposed, not run).
- Whether `i` carries norm -1 or +1 in this algebra (post 3 notes the choice must be specified).
- The meaning of `E = 1_eff(i)^(i·π·φ_i)` and of `Ω·C²` in the physical mapping.

## 4. Working rules

- Rules go in AXIOMS.md first. Code follows them, not the other way round.
- For any x = 0 work, state the assumed rule set in three lines before building, and let Josef correct it.
- A measurement of a real channel or a test run is reported as measured. Rules of the algebra are applied as stated.

## 5. The axioms as law in the code (redo-v18)

`aether/axioms.h/.c` is the substrate as one exact-integer module: Z[i, phi] as four integers, the infinite state as a flag, FIRE/AIR/WATER/EARTH, total reciprocation, T, the norms, the face, the tower. `aether/axioms_test.c` runs every axiom A0..A23 (26 checks) and `make law` fails the build if any of them, or the origin test, fails. `make nothirdparty` also scans the new files.

Findings from making them executable, stated plainly:
- **A18 wording.** `N_i(i*phi)` is `phi^2` (an element of Z[phi], as A17 says). The "norm +1" of the unit is the total norm `N_phi(N_i(u))`. The test checks that; A18's text could say "total norm".
- **A13 rows.** Only some rows hold exactly (`1/X = X-1`, `1+1/X = X`, `(X+1)/X^2 = 1`, `= 0` after subtracting 1, `= -1` after subtracting 2). The others (`X^2 = X+1` against `0`, `X+2` against `1`) hold as one class, not as equal faces: `face(X^2)` is 1, not 0. So under reading A9' the faces are not the row labels. This is a point for you to settle.
- **A9' (one class) makes the class test vacuous.** If every state is one class, `class(x) = class(y)` is always true. The content then lives in the exact identities and the faces. Reading A9' is still unconfirmed.
- **A20 ladder.** Built with the ladder's own rule inside Z[i,phi], level sizes are 3 -> 5 -> 5 -> 5. It stops at the five-state set, because `i*C` closes on `{+-1, +-i}` and `1/C` stays inside it, while `1/0` and `1/inf` are the infinite states, outside the finite set. So the ladder does not grow under that rule. Growth needs the operator behind `i', i''`, which the posts leave open.

## 6. The hybrid, labelled against the axioms

| Element | Status |
|---|---|
| Rings (A,B) -> (B,A+B), FIRE/WATER inverses, Cassini parity, tower mod a Mersenne prime, 4096-bit strand | axiom (A7, A14, A19, A21) |
| Lock word = parity + ring bits, healing by ring neighbours, no counter/length/tag/ack | axiom (A21: parity is the clock) |
| Origin (0,0) as a state, division and reduction by zero total | axiom (A0, A1, A11) |
| `ae4_mix` (the group check, DNA address) | built from FIRE (A7) and the tower (A19); the absorb/key framing and the output-byte selection are engineering choices |
| 9-bit symbol (7 angle bits, 2 radius bits), 8-step group, 2^22 DNA table, hit-run coding | engineering choices; no axiom fixes these numbers |
| Group check on the last step of 8 | engineering choice |
| `t_mod(a,0) = 0` | choice under A9 (the alternative `a mod 0 = a` is open) |
| Rest of the sinkhole (TLS, DNSSEC via OpenSSL) | outside zchg:// / hdgl://, untouched |

## 7. The hybrid on a real link (redo-v19)

`aether/pipe_udp.c` runs the hybrid (DNA over the dense counterless frames) over real UDP with the payload kinds of `tools/pipe_bench.py`: stop-and-wait, one ack byte per frame (the test harness). The two ends of the lock word are two different states, as the axioms have them (A11: inversion swaps 0 and infinity), and neither is ever a real ring phase:
- lock word `0x0000`, the ORIGIN frame (A0, X := 0): control, reset to the shared seed, or ask for the length and checksum.
- lock word `0xFFFF`, the INFINITE frame (A11): the bytes that follow are carried as they are, chosen whenever the coded form would cost more on the wire than the bytes. The ring does not step for it; both genomes still take the bytes in, so the next coded frame is coded against the same genome.

Live, a home node to the VPS (63 ms RTT, 0 retransmissions, every payload delivered exactly by length and checksum), 256 KiB per kind, wire bytes counted on eth0 in both directions, beside the existing tunnel measured with `pipe_bench.py` on the same link:

| payload | existing tunnel, wire/data | hybrid with data frames only | hybrid with origin and infinite frames |
|---|---|---|---|
| random | 1.26 | 2.40 | 1.27 |
| blocklist | 0.68 | 0.99 | 0.99 |
| json-log | 0.73 | 0.39 | 0.40 |
| repeat (64 KiB again and again) | 1.26 | 0.67 | 0.38 |
| zeros | 0.04 | 0.03 | 0.016 |

Speed: the existing tunnel runs 450 to 570 KiB/s; the hybrid 6 to 33 KiB/s. The 4096-bit ring is compute-bound at about 25 KiB/s per core (the same on loopback), and stop-and-wait adds the round trip. So the hybrid is smaller on the wire for repeating and structured data and equal on random data, and 20 to 100 times slower.

Found on the way: the dense frame buffers in `z8.c` held 256 steps with no bound, so a longer frame wrote past them (on the receiving side that is an attacker-sized datagram). Both sides now refuse a frame over 256 steps (480 symbols); tested under AddressSanitizer.

Not every zero and not every infinity is the same here, and this is the first place the code uses that: the origin frame (zero as the forced seed) and the infinite frame (infinity as the raw escape) are different states of the same lock word, not a data zero and not an overflow. Other zeros the axioms name (the face 0 of the class, the zero modulus, the terminal 0 of the orbit) and other infinities (the holographic infinity that projects to p) are not yet used by the code.

## 8. Zero is not empty (redo-v20)

Josef: zero is rich in information; not all zeros and not all infinities are the same. In the pipe this became:
- **The zero-class run.** An origin frame (lock word `0x0000`) with op `Z` carries a byte and a length: the byte and its length are the face of the frame (A9': one class, the face is the information). It moves neither the ring nor the genome (zero is the fixed point of FIRE and WATER), so a run costs the same few bytes whatever its length. A 256 KiB run of zeros now crosses the wire in 140 bytes out and 180 bytes back (0.0012x of the data), where the coded form cost 2,719 bytes (0.016x) and the existing tunnel about 10,000 (0.04x).
- **The infinite frame fills a packet** (up to 1,397 bytes), and dense frames hold 343 steps (643 symbols, 1,374 bytes, one packet).
- **Speed.** The DNA address is kept until the history moves (it was computed twice per byte), and the 4096-bit multiply skips zero limbs (the fold is sparse); results are identical bit for bit (`hybrid_test` prints the same wire figures) and `hybrid_test` runs in 35 s instead of 1 to 2.5 minutes. The pipe on loopback runs 65 KiB/s on random data (was 22).

Live, node B to the VPS, 256 KiB per kind, eth0 bytes both directions: random 1.08x, blocklist 1.06x, json-log 0.38x, repeat 0.32x, zeros 0.0012x; every payload delivered exactly. The existing tunnel on the same link: 1.26, 0.68, 0.73, 1.26, 0.04. Speed live 15 to 39 KiB/s (stop-and-wait over 63 ms), zeros instant; the existing tunnel runs 450 to 570 KiB/s.

Still not used: the other zeros (face 0 of a class that is not the origin, the zero modulus, the terminal 0 of the orbit) and the other infinities (the holographic infinity that projects to p).

## 9. The carrier (redo-v21, from forum 1094)

`aether/axioms.c` now carries a value as an integer pair `(p, q)` meaning `p/q`: inversion is the swap, `T` is `(p, q) -> (p + q, p)`, so `T(0) = inf` and the orbit of the origin runs `0, inf, 1, 2, 3/2, 5/3, ...` with the Cassini norm alternating +-1, all exact, no division (tests K1 to K6, 32 checks in all).

My reading, not Josef's words, and unconfirmed: a zero is the pair `(0, q)`. Every `(0, q)` is the same point and a different carried pair; what differs is its gauge `q`. An infinity `(p, 0)` carries `p` in the same way. That is the sense in which the zero is not empty, and it is what the zero-class run frame of the pipe does (the byte and the length ride in the face of an origin frame).

Open: whether "the carrier" means this integer pair, or the frame (the lock word and its two ends) that carries a payload in its face. The code does both today.

The kernel's own note that `0 = inf` is adjacency and not identity corrects how A12 read in my first draft; AXIOMS.md now says so.

## 10. High-fidelity zero (redo-v22)

Josef: the information is so dense and balanced that it reads as zero; the axioms permit massive information to be stored in "nothing". Executed form (tests Z1, Z2): a walk of 32 steps with 16 FIRE and 16 WATER nets to zero, the ring returns to its start exactly, and the path still carries 29.16 bits (601,080,390 balanced walks), recovered exactly from the steps by enumerative coding. About one bit per step survives the balance; the constraint costs only half of log2 of the length.

Stated plainly, so it is not read for more than it is: FIRE and WATER commute (they are multiplication by phi and by 1/phi), so every balanced walk ends at the same state. The information is in the order of the steps, not in the end state. It can be read only by one who sees the steps. What reads as zero is the net; what is kept is the path.

Not built, and a trade-off to decide: a frame that is a closed loop (its steps net to zero) returns the ring to the origin, so a lost frame costs the ring nothing and nothing has to heal. The price is that each frame then reads its references from the same ring states, so the per-frame evolution of the ring (the keyed stream property) is gone.

## 11. Order does not matter (redo-v23)

The counterless tunnel of redo-v11 made order matter: the ring step was the position, so one frame in flight and a round trip per frame. redo-v23 stitches back the earlier tunnel's one property, that arrival time and order do not matter, and nothing else: each frame carries an 8-byte trailer, a frame number (24 bits, with a run byte on top) and the ring step the frame starts at. The sink puts a copy of its ring at that step, so any frame decodes on its own whatever arrived before it; the genome is fed in frame-number order from a reorder buffer (1024 frames). Selective resend, per-frame acks, duplicates acked without decoding. Cost: 8 bytes a frame (random 1.022x to 1.028x).

Live node B to VPS, 1 MiB, KiB/s (stop-and-wait figures at 256 KiB): random 17 -> 129 (window 8) -> 146 (32) -> 149 (64); json-log 27 -> 80 flat; blocklist 75 flat; repeat 143; zeros 16,000. 0 retransmissions, every payload exact. Wire cost unchanged. Loopback test (make pipe_test): 5% loss, 50% reordering and 30% duplicates still deliver exactly.

What binds now: random is near the one-socket send rate; the coded kinds sit at 75-80 KiB/s whatever the window, so the sender's genome encode (one sequential chain) and the sink's genome decode bound them, not the link. The next lever is the genome address, not the round trip.

## 12. The three-way (redo-v24, 0.4.0 on the three nodes)

0.4.0 built in place on each node (the previous binary and env file kept as backups on each node). The HA / Mesh preset applied on all three: ZH_HDGL_UPSTREAM=1, ZH_SYNC_INTERVAL=30, ZH_ITERATIVE=1, ZH_DNSSEC=0, ZH_CACHE_MIN_TTL=300; ZH_PEERS node A: node B + VPS, node B: node A + VPS, VPS: none (it cannot dial the home nodes). a home node joined the tunnel like 101 (ZH_TUNNEL, LISTEN 127.0.0.1:9900, PEER the VPS, DEST 127.0.0.1:9904, PULL) and now shares the mesh's LN_CLUSTER_SECRET (its own was different; the tunnel and cluster frames are HMAC-signed with it). The VPS lists both home nodes as ZH_TUNNEL_NAT_PEERS.

Tunnel, 1 MiB, one node at a time (hdgl, KiB/s, wire/data): node B random 1090 (1.22x), blocklist 1396 (0.64x), json-log 1508 (0.70x), zeros 2373 (0.01x); node A random 1056, blocklist 1319, json-log 1310, zeros 2375: the same. Both nodes at once, 8 MiB each: every kind delivered exactly; hdgl random 1471 / 1436, json-log 2444 / 2613, zeros 21915 / 20910; the plain pipe slower under contention on one uplink (node A random 646 KiB/s).

Hybrid pipe (pipe_udp, window 32), four pipes at once, 1 MiB each: node B to VPS, node A to VPS, node B to node A, node A to node B. All exact, 0 retransmissions, wire cost as alone (random 1.027x, blocklist 0.822x, json-log 0.297x, repeat 0.126x, zeros 74 B). Speed about half of a pipe alone (74 to 92 KiB/s random, 31 to 35 json-log): each node ran a sender and a sink, and the VPS has one core.

Found and not fixed: hdgl:// DNS forwarding sends the answer back to the requester's own address as a new frame, so it cannot cross NAT (the VPS cannot reach private LAN addresses). Between node A and node B it can; between a home node and the VPS only the tunnel, which polls, works. No DNS query was sent to any resolver in this test.

## 13. A genome that keeps learning (redo-v25)

Asked: faster with time, no forgetting between sessions, no ballooning, genomic traffic improving with time. Three changes, all in `aether/dna.*` and the pipe:

1. **Kept between sessions, bounded.** `dna_save` / `dna_load`: the used entries and their memo, a checksum, written to a temporary file and renamed. The table is 2^22 entries whatever the traffic, so the genome and its file can only fill (at most 64 MiB), never grow. After 3 live sessions of 2 MiB each the file is 3.2 MB.
2. **The two ends agree before they use it.** The session's first frame carries the genome's fingerprint (kept as the genome changes, no scan). Equal: both keep it. Different, or a damaged or missing file: both start empty, and the run still delivers exactly. Tested: a damaged file is refused (dna_persist_test), and a sink that lost its genome made the sender reset with the data intact (loopback).
3. **Faster with use.** An entry now remembers where the history after its byte lives (a memo, derived, never sent, cleared whenever the entry changes or is rolled back). Walking traffic the genome has seen costs a lookup instead of a fold of the 4096-bit strand: a second pass over known data is 3.3x faster than the first and 11x faster than the same walk without the memo; the symbols and fingerprint are identical with and without the memo (tested, with rollbacks).

Live node B to VPS, window 32, 1 MiB per kind, sink restarted between sessions, same kind of traffic with different records each session (PIPE_SEED):

| Session | json-log wire | json-log KiB/s | blocklist wire | blocklist KiB/s |
|---|---|---|---|---|
| 1 (empty) | 0.297x | 332 | 0.820x | 162 |
| 2 | 0.254x | 359 | 0.715x | 174 |
| 3 | 0.249x | 362 | 0.675x | 178 |

(redo-v23 had json-log at 80 KiB/s: most of that gain is the memo, which also works inside the first session on any structure it has walked before.) Loopback 3 sessions: json-log 0.359x, 0.295x, 0.276x. Random data does not improve and is not meant to.

Not done: the genome is per pair of ends and per direction; several peers need a file each. Old entries are only replaced, never aged out, so a table that has filled with stale traffic costs some collisions until it is overwritten. The daemon does not use any of this yet.

## 14. Making the pipe secure, with the tree's own code only (redo-v27)

The question was whether the hybrid pipe is secure in its own way. Read honestly, as built in redo-v25 it was not: the ring was seeded from the public string "pipe-udp", nothing authenticated a datagram (the only guard was the sender's IP address, which can be spoofed), and the 9-bit step checks catch damage, not forgery. Measured: a listener with the wrong key still read 75 to 80 % of the symbols the frames carried (the ring checks the symbols, it does not hide them). So the ring is a synchroniser, not a secret.

The patch uses only `ae4_mix` (the tree's keyed mix; libc and libm), in `aether/pipe_auth.h`:

1. **A shared secret** (`PIPE_KEY`, required on both ends, never printed).
2. **A mutual hello.** The sender sends H (a fresh random number, tagged under the secret); the sink answers B (its own random number, tagged under the secret). Each has shown the other it holds the secret. The session key comes from the secret and both numbers, so nothing recorded in an earlier session verifies in this one.
3. **A 12-byte tag on every datagram** (frames, acks, reset, end), under the session key; a datagram whose tag does not verify is dropped unread, before any state changes. The labels differ per kind, so a tag cannot be reused as another kind.
4. **Encryption of every frame body** by a keystream from the same mix (nonce = the frame number and ring step, unique per session key), encrypt then tag. The lock word stays in the clear (it is how the receiver tells the frame kinds apart).
5. **The ring is seeded from the public hello numbers, not the key**: it synchronises the two ends; nothing about the key travels through it.

Found while measuring the mix: its first 32 output bytes do not diffuse (byte 0 changes in 1 % of trials when a random input bit flips); bytes 32 and up do. Tags and keys use bytes 32 and up (`TAG_OFF`). That weakness of `ae4_mix` is untouched and worth fixing in the mix itself.

Shown (`make auth_test conf_test attack_test`, all pass): every one of the 11,200 single-bit alterations of a 1400-byte frame and all 96 tag-bit alterations rejected; a key differing in any one bit rejected; 1,000,000 random tag guesses, 0 accepted; tag bits flip 0.47 to 0.53 per input bit flipped; no 64-bit repeats among 200,000 tags; session keys change by 63.7 of 128 bits per flipped hello bit; a recorded session's reset and frames replayed into the next session are dropped; an attacker on the allowed address with no key gets no reply to 200 random datagrams, an untagged reset or end, or a hello under a wrong key; a wrong-key sender gets no session; a listener without the key reads 0.4 % of symbols (chance 0.2 %, the unencrypted control reads 99.8 %), and the ciphertext bytes are uniform (chi-square 248 for 255 expected).

Cost: +1 % on the wire (0.297x to 0.300x, random 1.027x to 1.036x), no measurable change in speed. Live, three nodes, keyed from each node's own cluster secret: 18 of 18 transfers exact, a wrong-key sender refused.

**Not shown, and not claimed:** that `ae4_mix` resists a determined forger or key-recovery attack. These are statistical checks and behaviour tests, not a proof, and nobody outside has analysed it. Not hidden either way: the length of the frames (zeros cost 74 bytes, random 1.04x) shows how compressible the data is; the lock word is visible; the genome fingerprint in the reset is visible; a replayed hello makes the sink answer (harmless) and can displace a handshake in progress (a denial of service, not a break). The daemon's own tunnel is unchanged: HMAC-authenticated, not encrypted.

## 15. The ring made fast (redo-v28)

Profile (WSL, one core, 400 KB of JSON log): frame building 51 % of the time at 7 µs per symbol, because every ring step read the 4096-bit ring out with two 4096-bit multiplies; the keyed mix (tags and keystream) 9.6 µs per 32 bytes from one 67-limb squaring.

Four changes, none touching the wire format. Proof of identity: a golden test codes 300 KB (structured then random) and hashes every frame, every decoded symbol and 300 mix outputs, on the code before and after; all three hashes are equal (frame 71942662af158a8a, symbol d6a642b1df5eaa55, mix 915ce109d8838f83).

1. **Read-out by addition.** theta = a*PHI + b is linear in the ring pair and a step is (a,b) to (a+b,a), so theta(n+1) = theta(n) + theta(n-1) exactly (mod 2^4096). Two multiplies per step become one 4096-bit addition (`z8.c`).
2. **Squaring at half cost.** Each cross product once, doubled, plus the squares (`ae4_tower`): keystream 3.9 to 7.1 MiB/s, tag 122 to 71 µs per 1400 bytes.
3. **The genome address as a sum.** The fold of the 8-byte history and its read-out are linear too: theta(address) = theta(fire^8 start) + sum over the history of (byte+1) times a precomputed constant (`dna.c`). The one difference from the old code: the old fold added each byte to a limb without carry; this adds with carry, so the two differ only when a limb overflows (about 2^-56 per byte); the hashes above are equal over 300 KB.
4. **A table for the four radii** (the same pow, computed once).

Result, single core: first pass over JSON 466 to 1589 KiB/s (3.4x), known traffic 720 to 3228 KiB/s (4.5x). Loopback keyed pipe, window 32, 1 MiB: JSON log 973 KiB/s, random 666, blocklist 423 (before: about 150, 110, 75).


## 16. The pipe inside the daemon, and the genome in the tunnel (redo-v29)

**The pipe as a library** (`aether/pipe_lib.c`, `pipe_lib.h`): the protocol of `pipe_udp.c`, made two-way and long-lived. Per peer, a sending role and a receiving role on one UDP socket (a leading byte says which). Messages go in as byte strings (up to 65,000 bytes) and come out whole, once, in order, or not at all. Differences from the one-shot tool: a lost answer is answered again (a repeated hello gets the same answer; the one R already taken, repeated, gets the same ack and changes nothing); the session is renewed (fresh hello, fresh key) after a set number of frames, once the window has drained and the queue is empty so the stream is at a message boundary; a peer that stops answering is declared lost after about 60 resends, and queued messages are dropped (`pipe_send` says -1 when there is no session, so the caller sends another way). Test `pipe_lib_test`: clean link (4,000 messages each way); 5 % loss, 5 % reorder, 5 % duplicate; the same with the session renewed every 40 frames (20 renewals, no message lost); a long link (40 ms each way, jitter, the same impairments); a wrong key (never a session); 4,000 junk datagrams of every shape thrown at both ends (the session carries on). One bug the renewal test found and fixed: a message split across a renewal.

**The pipe in the daemon** (`src/zh_pipe.c`, off by default, `ZH_PIPE=1`): every cluster frame sent through `zchg_client_send_frame` (forwarded DNS, tunnel, list sync, leases, gossip) is signed as before and, if a pipe session to that peer is up, carried on the pipe instead of an HTTP POST; with no session it goes by HTTP as before. A tunnel POLL (it needs the HTTP answer) always goes by HTTP. On arrival the frame's own HMAC, CH-0 stamp, timestamp and source are checked and the same handler runs, on the daemon's select thread. The key is derived from the cluster secret with the tree's keyed mix; nothing new to configure. The UDP socket binds to the node's own address, on the cluster's uniform port. Not carried: a client's own query to a node, and a node's own queries to its upstream resolvers. Not reached: a peer that cannot take datagrams from you (behind NAT); it falls back to HTTP.

**The genome in the tunnel** (`src/zh_tunnel.c`): the per-stream living libraries (`hdgl_step`, an order-1 rank table) are replaced by the genome (`dna.h`), one per stream per direction, learning from that direction's bytes in order on both ends (the tunnel already opens a stream's frames in order and skips repeats). A record is a varint (count, raw flag) and then either the raw bytes (the genome had nothing to say; it still takes them in) or 9-bit symbols packed LSB first. The tunnel's wire format changes: both ends of a tunnel must run this version. `hdgl_step.c` stays in the tree for its own tests. Memory: a genome is a 16 MiB table and a 32 MiB memo allocated zeroed and touched only as it fills; two per open stream.
