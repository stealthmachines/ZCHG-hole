# ZCHG Hole versions

Each tag is a commit; each zip in `dist/` is `git archive` of that tag. `living-*` is the old line (branch `hdgl-living-lattice`, v0 on `master`); `redo-*` is the clean line (branch `lattice-redo`).

| Version | Commit | Date | Zip | What it is |
|---|---|---|---|---|
| living-v0 | 2909bcd | 2026-12-10 | dist/zchg-sinkhole-living-v0.zip | Stop recursive mode collapsing under bursts of cold lookups |
| living-v1 | f35e3ff | 2026-12-10 | dist/zchg-sinkhole-living-v1.zip | Living φ-Spiral lattice on zchg:// / hdgl:// |
| living-v2 | d2f7243 | 2026-12-11 | dist/zchg-sinkhole-living-v2.zip | Tafel Phase 6/7 wire for hdgl:// tunnels, 24 frames per request |
| living-v3 | ffcc88f | 2026-12-11 | dist/zchg-sinkhole-living-v3.zip | Bandwidth waterfall for hdgl:// tunnels: seven rungs and predictive residual |
| living-v4 | c797c4d | 2026-12-11 | dist/zchg-sinkhole-living-v4.zip | HDGL-native codec (STEP words on ladder ticks) and NAT-capable tunnel |
| living-v5 | 6c97b1e | 2026-12-11 | dist/zchg-sinkhole-living-v5.zip | HDGL engine: shared generator over raw UDP (hdgl_engine/) |
| living-v6 | 9ff0dbd | 2026-12-11 | dist/zchg-sinkhole-living-v6.zip | HDGL engine: port the stream from Python to C |
| living-v7 | 22ddcfd | 2026-12-11 | dist/zchg-sinkhole-living-v7.zip | HDGL engine: integrity fold, Mode 3 cascades, batched UDP, wider window |
| living-v8 | 7f06bd2 | 2026-12-11 | dist/zchg-sinkhole-living-v8.zip | HDGL engine: live pacing between node B and the VPS |
| living-v9 | 208c635 | 2026-12-11 | dist/zchg-sinkhole-living-v9.zip | HDGL engine: compact datagrams (trace once per datagram) |
| living-v10 | 9d34284 | 2026-12-11 | dist/zchg-sinkhole-living-v10.zip | HDGL engine: emergent phi, RC lattice, genome64, Kuramoto pacing |
| living-v11 | 60c433b | 2026-12-11 | dist/zchg-sinkhole-living-v11.zip | HDGL engine: hdgl_pipe, a two-way analog pipe for a local browser |
| living-v12 | 336e3f4 | 2026-12-11 | dist/zchg-sinkhole-living-v12.zip | HDGL engine: forum post 1271 #2, #3, #4 as written |
| living-v13 | 1ee8ea5 | 2026-12-11 | dist/zchg-sinkhole-living-v13.zip | HDGL engine: mated lattices over the internet (hdgl_mate, hdgl_mate_link) |
| living-v14 | 4254c41 | 2026-12-11 | dist/zchg-sinkhole-living-v14.zip | HDGL engine: strand amplitude (1039 r_dim) and a loss-following pace |
| living-v15 | ebe61c1 | 2026-12-11 | dist/zchg-sinkhole-living-v15.zip | hdgl_mate_link: 1,024 samples a packet (256 steps a group) |
| living-v16 | d891291 | 2026-12-11 | dist/zchg-sinkhole-living-v16.zip | HDGL engine: hdgl_mate_pipe, the browser pipe on the mated lattices |
| living-v17 | 65ed39e | 2026-12-11 | dist/zchg-sinkhole-living-v17.zip | hdgl_mate_pipe: denser waves, small blocks, a fresh spread per resend |
| living-v18 | a3659ea | 2026-12-11 | dist/zchg-sinkhole-living-v18.zip | HDGL engine: strands on an even grid, values spread, sender self-check |
| living-v19 | 9d1eccd | 2026-12-11 | dist/zchg-sinkhole-living-v19.zip | hdgl_mate: read a whole wave straight off its samples |
| living-v20 | 50ed131 | 2026-12-11 | dist/zchg-sinkhole-living-v20.zip | hdgl_mate_pipe: blocks sized to their data (1-64 steps) |
| living-v21 | db91a13 | 2026-12-11 | dist/zchg-sinkhole-living-v21.zip | hdgl_mate_pipe: 64 x 64 grid, each step picks its spread |
| living-v22 | 33c8e3a | 2026-12-12 | dist/zchg-sinkhole-living-v22.zip | hdgl_mate_pipe: the keyed lattice is the pipe's encryption |
| redo-v1 | 57d353c | 2026-12-12 | dist/zchg-sinkhole-redo-v1.zip | HDGL-native codec (STEP words on ladder ticks) and NAT-capable tunnel |
| redo-v2 | 167db8c | 2026-12-12 | dist/zchg-sinkhole-redo-v2.zip | zchg:// / hdgl://: the lattice's own phi-mix in place of HMAC-SHA256 |
| redo-v3 | 8d97680 | 2026-12-12 | dist/zchg-sinkhole-redo-v3.zip | hdgl://: white-noise stealth carrier (forum 1248) on the Tafel wire frames |
| redo-v4 | f9a7d36 | 2026-12-12 | dist/zchg-sinkhole-redo-v4.zip | hdgl://: the substrate as the only machine; the stealth carrier on waves, not atoms |
| redo-v5 | 2d33970 | 2026-12-12 | dist/zchg-sinkhole-redo-v5.zip | aether/: a clean module from the four posts only (1063/9, 1051/21, 876/9, 876/10) |
| redo-v6 | f628df6 | 2026-12-12 | dist/zchg-sinkhole-redo-v6.zip | aether/: spiral8, the double-strand phi-spiral as the wire (forum 876/9, 876/10) |
| redo-v7 | ee797d4 | 2026-12-12 | dist/zchg-sinkhole-redo-v7.zip | aether/spiral8: 128 angles x 4 radii, 9 bits a strand point |
| redo-v8 | aaab1ce | 2026-12-12 | dist/zchg-sinkhole-redo-v8.zip | aether/: the spiral-addressed library (s8lib), and frames as long as their data |
| redo-v9 | 64056fc | 2026-12-14 | dist/zchg-sinkhole-redo-v9.zip | aether/: the strand at 4096 bits, two coupled spirals, and a library that learns what follows what |
| redo-v10 | daf46f7 | 2026-12-14 | dist/zchg-sinkhole-redo-v10.zip | aether/: the counterless tunnel (z8) from the TX / RX / LOCK / HEAL file; the library, the frame count, the hint and the tag are gone |
| redo-v11 | this zip | 2026-12-14 | dist/zchg-sinkhole-redo-v11.zip | aether/: the DNA that replaces the library (dna), over the counterless tunnel |

The line the latest work is on: `lattice-redo`, `redo-v11` (the DNA over the counterless tunnel, `aether/dna.c` and `aether/z8.c`).
