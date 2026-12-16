# ZCHG Hole: the winners (top 7), and the hybrid

## The hybrid: redo-v12, on 4096 as redo-v13

redo-v13 is the same hybrid with the DNA's addresses moved from a 64-bit ring to the 4096-bit strand (the history is folded into (a,b) one limb per place, FIRE, theta, base-4096 digits give the slot and check). The tunnel was already 4096. Costs: 2.40x new data, 0.145x repeats, 0.674x with 1% changed, 0.784x word stream, all exact at 5% loss. The test takes about a minute instead of seconds, because every address now reads theta at 4096 bits. A first attempt that folded the history into one limb collided (repeats cost 1.8x): the fold has to be injective.

## The hybrid: redo-v12

Built from the three winners that do different jobs and do not conflict:
- **redo-v11 / v10** for the frame: no counter, no length, no tag, no ack, ring lock word with healing.
- **redo-v7** for density: each step carries two 9-bit symbols (S+ and S- each its own), where v10/v11 sent one symbol and spent the other strand on agreement.
- **redo-v9 / v11** for repeats: the DNA predicts from the ring, so a repeated object costs a run, not its bytes. No library.

The agreement check moved from every step to one 9-bit check per group of 8 steps, made with the ring's own mix. A flipped sample marks its own group (15 symbols) and nothing else.

| Case (5% frame loss, all delivered exactly) | v11 | **v12 hybrid** |
|---|---|---|
| New random bytes | 4.74x | **2.40x** |
| One 20 KB object, 20 times | 0.280x | **0.139x** |
| 100 KB x4 passes, 1% changed | 1.363x | **0.671x** |
| 12-word stream | 1.567x | **0.783x** |

It is not what redo-v1 is for: redo-v1 still wins on new data (1.06x), because it sends plain bytes. v12 is digital bytes shaped as waves; the 2.4x is the price of that shape, with no counter or library. Not wired into the daemon yet.

Found on the way: the first 4 output bytes of `ae4_mix` hardly follow its input (byte 0 took 9 values over 300 inputs). The group check uses bytes 8 and 9. `z8_init` still uses all 16 bytes of its key; 12 of them are sound. Not changed, since it is in code you did not ask me to touch.



Picked from the ranking in `VERSIONS.md`. How I chose, so you can overrule it:

1. **Measured effective bandwidth first**: bytes on the wire per byte of data, for new data and for repeated data.
2. **One winner per job.** If two versions do the same job, only the better one is here.
3. **Your rules**: nothing third party in the carrier, and each version labelled for what it really is (digital codec, or digital bytes shaped as waves).

| # | Version | Wins at | Number | Honest label |
|---|---|---|---|---|
| 1 | **redo-v1** (= living-v4) | New data | 1.06x on a captured browsing stream (text 0.51x, JSON 0.53x) | Digital codec |
| 2 | **living-v22** | Best wave pipe on a real link | 1.47x live between home and the VPS, keyed by the lattice | Digital bytes shaped as waves |
| 3 | **redo-v9** | Repeated data | 0.111x on a 20 KB object fetched 20 times; 0.566x with 1% changed | Waves on 4096-bit coupled strands, with a library kept at both ends |
| 4 | **redo-v7** | Wave wire in the clean aether line | 2.00x on new data, 0 wrong over a 5% loss link | Digital bytes shaped as waves |
| 5 | **redo-v11** | Your design intent: no counter, no length, no tag, no ack, no library | 4.74x on new bytes, 0.280x on a repeated object | Waves with the DNA in place of the library |
| 6 | **living-v10** | Fastest bulk copy | 112 MB up in 5.6 s against about 44 s for TCP, between two nodes holding the same library | Digital |
| 7 | **redo-v4** | Hiding that traffic exists | 0 wrong of 11,200 bits at 0.875 bits a frame; the wire is 2,341x the data | Waves in white noise |

## Why each one

- **1. redo-v1** costs the least on new data of any version. If one version has to be deployed to move new bytes, it is this one.
- **2. living-v22** is the only wave pipe measured on a real link, and it keeps the page byte-identical. It is the best answer to "does the wave pipe work live".
- **3. redo-v9** is the cheapest on anything seen before. The price: both ends keep a library, which you have since asked to remove.
- **4. redo-v7** is the cheapest wire in the aether line. It carries a frame tag and a counter, which redo-v10 and redo-v11 remove.
- **5. redo-v11** is the one that matches how you described the tunnel. It is not cheap on new data. Its use is when no counter, no tag and no library may exist.
- **6. living-v10** wins on speed, not on bytes: it is the fastest, between nodes that already hold the same library.
- **7. redo-v4** is the only stealth carrier that works. It is a hiding channel, not a fast one.

## Left out, and why

- **redo-v3**: the atom stealth carrier. Atoms read 8% to 52% wrong; redo-v4 replaces it.
- **redo-v10**: redo-v11 is the same tunnel with the DNA added.
- **redo-v8, redo-v6, redo-v5**: each is beaten by redo-v7 (wire) or redo-v9 (repeats).
- **redo-v2**: redo-v1 with the lattice's own mix in place of HMAC. Worth deploying instead of redo-v1 if no OpenSSL may be in the tunnel, but its bandwidth is redo-v1's.
- **living-v1 to v21 except v10 and v22**: steps on the way; none has a measured advantage over the seven above.
- **Your numbered zips (1) to (14) and the five library zips**: these are the plain sinkhole, with no lattice and no bandwidth numbers, so they are not in a bandwidth ranking. For a plain DNS sinkhole on one node, the last of them (the 18:36 zip, the same as living-v0) is the one to use.

## One caution

Nothing in the seven has been wired into the sinkhole's daemon over your real traffic except living-v10 and living-v22 (and redo-v1, which is the same code as living-v4). The aether versions (redo-v7, v9, v11) are tested over a simulated lossy link.
