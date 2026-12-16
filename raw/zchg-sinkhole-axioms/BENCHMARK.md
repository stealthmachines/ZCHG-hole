# ZCHG Hole: batch benchmark of every tagged version

Run 2026-12-14 on this machine (WSL, gcc -O2), one build per tag from `git archive`, 36 tags: living-v0 to living-v22 and redo-v1 to redo-v13. redo-v14 and redo-v15 were made after the batch started and are not in it; redo-v14 is redo-v13 plus a link check, redo-v15 is redo-v14 plus the dashboard presets.

**What this is not.** It is CPU and simulated-link benchmarking. Nothing here is live traffic, and nothing touched the live container or the test nodes. The living line's live figures (living-v10 bulk copy, living-v22 on the home-VPS link) come from earlier runs and are not repeated here.

## 1. The codec bench, same corpora, every version that carries it

`tools/hdgl_bench.c`, wire bytes as a percentage of the original (lower is better); every run round-trips exact.

| Versions | random | blocklist text | JSON log | same 64K x16 | zeros |
|---|---|---|---|---|---|
| living-v0, living-v1 | no bench tool in the tag | | | | |
| living-v2, living-v3 (Tafel wire only) | 105.7 | 105.7 | 105.7 | 105.7 | 105.7 |
| **living-v4 to redo-v13: 30 versions, one codec** | 105.9 | 50.5 | 53.3 | 51.9 | 0.2 |

The codec was frozen at living-v4 and every version after it, in both lines, runs the same code, so this benchmark cannot separate them. Hybrid, DNA and wave work is in sections 2 and 3.

## 2. The living line: the wave engine (`hdgl_engine`)

| Version | self-check | test_stream | test_wave | test_matecodec, wire x the data over its configs |
|---|---|---|---|---|
| living-v5 | pass | - | - | - |
| living-v6 | pass | pass | - | - |
| living-v7 | pass | pass | - | - |
| living-v8 | pass | pass | - | - |
| living-v9 | pass | pass | - | - |
| living-v10 | pass | pass | - | - |
| living-v11 | pass | CRASH | - | - |
| living-v12 | pass | CRASH | - | - |
| living-v13 | pass | CRASH | pass | 6.00-6.25 |
| living-v14 | pass | CRASH | pass | 4.29-5.38 |
| living-v15 | pass | CRASH | pass | 4.29-5.38 |
| living-v16 | pass | CRASH | pass | 4.29-5.38 |
| living-v17 | pass | CRASH | pass | 1.90-2.46 |
| living-v18 | pass | CRASH | pass | 1.85-2.22 |
| living-v19 | pass | CRASH | pass | 2.22-4.91 |
| living-v20 | pass | CRASH | pass | 2.22-4.91 |
| living-v21 | pass | CRASH | pass | 2.22-4.91 |
| living-v22 | pass | CRASH | pass | 2.22-4.91 |

- **test_stream crashes in living-v11 to living-v22 (fixed in living-v23, see below)** (exit 136, a division by zero at `hdgl_engine/hdgl_stream.c:499`, `% d->traffic.cap` with a cap of 0). It passed in living-v6 to living-v10. I did not change any old tag. Whether the cause is the library or the test not setting up the traffic table, I have not established.
- **test_wave** (atoms): 96x the data at 3 bits a symbol, 136x at 4; error free to 20% loss, 0.2% to 0.3% symbol errors at 50%.
- **test_mate**: 12x to 20x the data.
- **test_matecodec** is the one that moves: 6.00 to 6.25x in living-v13, 4.29 to 5.38x in v14 to v16, 1.85 to 2.46x in v17 and v18, 2.22 to 4.91x in v19 to v22. Some configurations in those ranges show bit errors at loss; the ranges do not say which.

## 3. The redo line: the aether code

| Version | What the batch ran | Result |
|---|---|---|
| redo-v1, v2, v3 | codec bench only (tag has no aether tests) | as section 1 |
| redo-v4 | substrate check, atom stealth carrier | substrate checks PASS; atom carrier 4.7% wrong bits, 1170x the data. The wave carrier's figures (0 wrong of 11,200 bits, 0.875 bits a frame) are from an earlier run and not in this batch's log |
| redo-v5 | aether algebra tests | 12 PASS; strand wave link 2.52x the data, 0 wrong over a 2.2% loss channel |
| redo-v6, v7, v8, v9 | the aether Makefile only | same algebra and wave-link results (2.52x). The spiral8 and s8lib tests of these tags are not in the Makefile, so they were not run here; their figures (2.26x, 2.00x, 0.269x, 0.111x) are from earlier runs |
| redo-v10 | + counterless tunnel | z8: 253,504 symbols, 0 wrong at 5% loss, 4.70 bytes per 9 bits; ring lock measures lost steps exactly |
| redo-v11 | + DNA | new random 4.738x; repeated 20 KB object 0.287x; 1% changed 1.371x; word stream 1.565x |
| redo-v12 | + hybrid | new 2.403x; repeats 0.139x; 1% changed 0.671x; word stream 0.783x |
| redo-v13 | hybrid on the 4096-bit strand | new 2.403x; repeats 0.145x; 1% changed 0.674x; word stream 0.784x |

All of the above is exact delivery at 5% frame loss over a simulated link. Runtime of the whole redo-v13 batch entry: 150 s, against 42 s for redo-v12, because every DNA address now reads a 4096-bit theta.

## 4. Not in this benchmark

- **living-v0, living-v1, the five library zips, and your numbered (1) to (14):** no codec or wave bench tool in them.
- **Live links.** The living line's live figures are in `VERSIONS.md`; the redo line has never been run over a live link.
- **CPU throughput** of the codec is in the raw logs but varies run to run (the random-data row shows 12 to 15 MB/s); I have not ranked on it.

## 5. After the batch: zero as a state

The `test_stream` crash was a divide by zero (`% traffic.cap`, cap 0 when no traffic table is kept) and, under it, a second fault: `apply` read an empty traffic table for a plain library hit whose ref equals the FOLLOW or NEWWORD byte, because the parse gates those two on learn and `apply` did not. living-v23 makes the reduction total (`hdgl_tmod`: reduction by 0 is the origin, 0) and gates `apply` the same way as the parse. `test_stream` now passes all its lines, and runs clean under the undefined-behaviour checker. redo-v16 adds `aether/total.h`, the (0,0) origin on both rings, `origin_test`, and `make ubsan`.
