# HDGL engine: shared generator, raw UDP

This engine is built from the "Pure analog-over-digital HDGL engine" directive (2026-12-11). Both ends hold the same generator and the same `discoveries.jsonl`. Only 16-byte Z[φ] coordinate headers cross the wire, plus 7-rung ladder floats when a waveform is novel. There is no TCP, no HTTP and no TLS.

Everything is C11, built with `-Wall -Wextra -Werror`. There is no Python in the engine.

| File | What it is |
|---|---|
| `hdgl_core.h/.c` | The hot path, with no allocation:<br>• STEP / S, both norms, the ORACLE gate<br>• the Lucas trace and Yin⁻¹<br>• Q0.64 phase → 85 atoms<br>• batch pack / unpack |
| `hdgl_library.h/.c` | Turns `discoveries.jsonl` into a binary cache and loads it.<br>H(1) is decided exactly with three-prime modular arithmetic, so the huge coefficients need no bignum library. |
| `hdgl_stream.h/.c` | The stream:<br>• the clock and the 182-slot table<br>• the encoder and decoder<br>• the UDP sender and receiver, with acks, lost-epoch requests and the window |
| `hdgl_mesh_route.h` | The O(1) router: FIX, NULL, DUAL, STEP / S, ROT90 |
| `hdgl_stream_main.c` → `hdgl_stream` | The command line: `index`, `send`, `recv` |
| `libhdgl_core.so` | All of the above as one shared library |
| `verify.c`, `test_stream.c` | The directive's mandatory assertions, and the stream selftest |
| `bench.c`, `test_stream --bench` | The hot-path rate, and the UDP loopback benchmark |

```
make                                   # everything
make discoveries.hdglib                # index discoveries.jsonl (about 22 s)
make test                              # ./verify and ./test_stream
make stream_bench                      # UDP loopback, four mixes
./test_stream --library discoveries.hdglib --bench --ticks 2000000 --withhold-every 50
./hdgl_stream recv 0.0.0.0:9911 out.ticks --library discoveries.hdglib
./hdgl_stream send 10.0.0.2:9911 in.ticks --library discoveries.hdglib
```

A ticks file is a run of 56-byte ladder ticks: 7 float32 amplitudes, then 7 float32 delays. Both ends must use the same `discoveries.hdglib`. Without one, both use the unit RC ladders n = 1..300. `discoveries.jsonl` is not committed because it is 387 MB.

## Wire, per tick (16 ticks to a datagram)

| Mode | Bytes | What crosses |
|---|---|---|
| 0 LibHit | 16 | The header only. (a, b) is one of the 182 unit-orbit points. Both ends hold the same table that maps each point to a library structure, and the receiver rebuilds the 14 floats itself. |
| 2 Sparse | 20 | The header plus a u32 discovery number, for one of the other 69,394 structures. That structure then takes the least recently used slot at both ends. |
| 1 Full7Rung | 72 | The header plus 14 float32, for a novel waveform. |
| 3 Dual | 20 | The header plus two slot numbers, for a novel waveform that is the cascade of two of the 16 most recently used structures. The idea comes from library_first.py's LP × HP band-pass: transfer functions multiply, so amp = amp_i·amp_j / base^k and delay = d_i + d_j − k·2π/φ² (mod 2π). Both ends compute it identically. |

Every tick's trace s also carries a golden-phase mix, mod 2⁶¹−1, of:
- its payload words (14 floats, or the u32 of Mode 2 or 3)
- its mode
- its (a, b)

The coefficients are (i+1)·⌊2⁶⁴/φ⌋ mod p, and every one is nonzero mod the prime. So any single-bit change in a tick moves s off the trace chain, at no extra wire cost.

The first two ticks of each datagram are never Mode 0. Their clock points (k div 60) mod 182 and (k div 10,920) mod 182, together with s, place the datagram among 1,987,440 epochs. So up to 65,536 ticks can be in flight. Datagrams go 32 to a system call through `sendmmsg` / `recvmmsg`.

A structure's own tick is computed from its transfer function H, with rung k listening at ω_k = φ^(k−3):
- amplitude = (√φ·0.92^φ)^k · |H(jω_k)|
- delay = k·2π/φ² + arg H(jω_k)

### Compact datagrams (`--wire compact`)

This follows rt_codec.py's fixed 64-bit packets. The trace and the clock are carried once per datagram instead of once per tick.

A compact datagram is laid out as:
1. One 16-byte header, with mode 7.
   - (a, b) is the clock point (k div 60) mod 182.
   - s is trace(k0) plus a golden-phase mix of every byte after the header.
2. The slow clock hand (1 byte).
3. The tick count (1 byte).
4. Two mode bits per tick (4 bytes).
5. Each tick's payload:

| Mode | Bytes per tick |
|---|---|
| 0 LibHit | 1 (the slot) |
| 3 Dual | 2 (two slots) |
| 2 Sparse | 3 (the discovery number) |
| 1 Full7Rung | 56 |

The receiver accepts either kind of datagram. Across 32 datagrams, every single-bit flip was refused: 82,400 of 82,400.

### The substrate inside the engine

- **φ emerges.** `hdgl_phi_emergent()` runs Newton's method on x² = x + 1 from 1.5. The selftest checks floor(φ·node A) = 161 and φ² = φ + 1 exactly. The lattice and the pacing read φ from it.
- **The emergent lattice.** This is every geometric RC ladder in discover_rc.py's form: series R, shunt C, R_k = ρᵏ, C_k = γᵏ.
  - Depth runs from 1 to 16.
  - ρ and γ come from the rational layer of height ≤ 12, in discover_rc.py's order. That gives 132,496 ladders.
  - Each end computes all of them in 0.5 s, and the stream on node B and on the VPS hashed identically. The lattice is never stored or sent.
  - A tick that is a lattice point crosses as a Mode 2 number with bit 23 set: 3 bytes on the compact wire.
- **genome64.**
  - The low 32 bits fingerprint the library and the high 32 the lattice, both as golden-phase folds.
  - The receiver sends it in its hello and its early acks. A sender holding a different one stops instead of streaming ticks the other end would misread.
- **Pacing is the Kuramoto lifecycle**, PLUCK → SUSTAIN → FINETUNE → LOCK, with K_j = 4·φ^(1−j) and γ_j = (φ⁻⁴/3)·φ^(−j).
  - Per round trip the pace grows by K_j·γ_j: 31.5%, 12.0%, 4.6%, then 1.75%.
  - Trouble (a newly lost epoch or a swollen echo) cuts the pace by φ^(−1/3) and moves to the next state.
  - The disorder is the CV of the delivered rate over 8 round trips. Below each state's exit (0.50, 0.30, 0.10) the pace also moves on, and below 0.05 it is LOCK.
  - After 8 quiet round trips it plucks again, one state back.

## What building it showed

1. **The Lucas trace repeats every 60 epochs.** Mod 2⁶¹−1, s → s²−2 runs in cycles of 60, whatever the seed, because 2 has order 60 there. Some seeds fall to the fixed point 2 instead. Seed 4 (Lucas–Lehmer) gets there after 61 steps, and the 123456789 in the mandatory assertion after 60.
   - So s alone names an epoch only modulo 60.
   - The first tick of each datagram is therefore never Mode 0. Its (a, b) is the clock point (k div 60) mod 182, and with s that places the datagram among 10,920 epochs.
   - With one clock point, only 5,396 ticks could be in flight. On loopback that capped the stream near 1 M ticks/s, and on a 50 ms link it would cap it near 0.1 M.
   - The second tick now carries the slow hand, which raises the in-flight limit to 65,536 ticks.
2. **The ORACLE gate (N_φ = ±1) admits only consecutive Fibonacci pairs.** That is 182 points inside int32. So a 16-byte Mode 0 header can name 182 structures, and the rest go as Mode 2.
   - In discoveries.jsonl, only 124 structures have H(1) on the orbit, at 25 distinct points. Those 25 sit at their natural coordinates in the table.
3. **Bit flips.** Across 32 datagrams, every single-bit flip was refused:
   - 65,536 of 65,536 header flips
   - 77,440 of 77,440 payload flips (floats and numbers)

   Before the coordinates went into the mix, one flip slipped through. Flipping one bit took a Mode 0 header from (−1, 2) to (−1, 0), which is also a valid orbit point.
   - Nothing here is secret, so anyone who knows the algebra can write a valid tick. The checks catch damage, not forgery.
4. **Yin⁻¹ names what was lost, but cannot recreate it.** The receiver lists the exact missing epochs, and the sender resends only those. Content that never arrived has to be sent again.
5. **The directive's `hdgl_air_unstep` is not the inverse of STEP.** It maps (a, b) to (a+b, a+2b). I kept it as written. Rewinding the lattice uses `hdgl_unstep`, which maps (a, b) to (b, a−b).

## Measured (WSL2, one core each side)

- **C hot path** (pack, unpack and gate): 84 M ticks/s with all ticks novel, and 135 M ticks/s with all ticks library hits.
- **Per tick, without sockets**: encode 166 ns, pack 123 ns, decode 113 ns. Decode was 427 ns before these two changes:
  - folding mod 2⁶¹−1 instead of dividing
  - running Yin⁻¹ once per datagram, since every later tick is held to s(k) exactly
- **UDP loopback, sender to receiver**, byte-exact on 4 M ticks:

  | Mix | Ticks a second | Before this round | Wire bytes a tick |
  |---|---|---|---|
  | All novel | 1.41 M | 0.64 M | 73.8 |
  | 50% library | 1.68 M | 0.83 M | 46.3 |
  | 90% library | 2.30 M | 0.98 M | 24.3 |
  | 99% library | 2.61 M | 0.98 M | 19.4 |
  | 50% library + cascades | 1.94 M | — | 22.9 (45% went as Mode 3) |

- **What gave the gain:** the wider window did most of it. Batching alone moved little, because syscalls were not the ceiling.
- **With 1 datagram in 50 withheld**: 1.07–1.39 M ticks/s, still byte-exact.
- **Live, between a home node (home, behind NAT) and the VPS**, 2 M ticks (112 MB) each way, `--pace auto`, all byte-identical. TCP is a plain socket carrying the same 112 MB:

  | Direction | Mix | HDGL | Plain TCP | Raw MB/s, HDGL vs TCP |
  |---|---|---|---|---|
  | Up (home uplink) | 90% library | 19.8 s | 44 s | 5.7 vs 2.5 (2.2×) |
  | Up | Library + cascades | 19.0 s | 44 s | 5.9 vs 2.5 (2.3×) |
  | Up | All novel | 56.5 s | 44 s | 2.0 vs 2.5 (0.8×) |
  | Down (VPS → home) | 90% library | 6.4 s | 10.4 s | 17.4 vs 10.8 (1.6×) |
  | Down | Library + cascades | 6.0 s | 10.4 s | 18.9 vs 10.8 (1.7×) |
  | Down | All novel | 14.1 s | 10.4 s | 7.9 vs 10.8 (0.7×) |

  The upload TCP time is scaled from a 28 MB run (11.0 s); the download one is a full 112 MB run.

  All-novel traffic loses to TCP by exactly its header: 72 wire bytes carry 56.
  - Unpaced, the sender overran the home uplink and fell to about 10 k ticks/s, so pacing is what makes the link usable.
  - `--pace auto` works like the pilot rows in ladder_codec. Every 50 ms the sender sends a pilot that the receiver echoes, and the shortest echo is the reference.
  - The pace grows while echoes stay near the reference and the acks keep up. A new loss or a swollen echo cuts it by 15%.
  - Resends go at the same pace, and the receiver asks for whole datagrams.
  - A receiver behind NAT uses `--hello`: it greets a sender started as `send wait:<ip:port>`, which then streams back through the opening.
- **Compact wire, loopback, 4 M ticks, byte-exact**:

  | Mix | Ticks a second | Wire bytes a tick, compact | Wire bytes a tick, before |
  |---|---|---|---|
  | All novel | 1.32 M | 59.1 | 73.8 |
  | 90% library | 2.28 M | 9.9 | 24.3 |
  | 99% library | 2.70 M | 5.0 | 19.4 |
  | Library + cascades | 2.16 M | 7.5 | 22.9 |
- **Compact wire, live 101 ↔ VPS**, 2 M ticks (112 MB), `--pace auto`, all byte-identical:

  | Direction | Mix | Compact | Before | Plain TCP |
  |---|---|---|---|---|
  | Up | 90% library | 9.1 s | 19.8 s | ~44 s |
  | Up | Library + cascades | 7.5 s | 19.0 s | ~44 s |
  | Up | All novel | 45.4 s | 56.5 s | ~44 s |
  | Down | 90% library | 4.7 s | 6.4 s | 10.4 s |
  | Down | Library + cascades | 5.1 s | 6.0 s | 10.4 s |
  | Down | All novel | 11.7 s | 14.1 s | 10.4 s |

  Uploads are limited by the link. Library-rich downloads used only about 4 MB/s of a link that carries 10.8, so the limit there is elsewhere, probably the receiver's CPU on 101.
- **Library + lattice stream** (half library, half lattice ladders), compact wire:
  - Loopback: 5.4 bytes a tick, against 59.1 for ticks that are noise.
  - Live, 2 M ticks (112 MB), byte-identical: up in 5.6 s and down in 4.2 s. Plain TCP takes about 44 s and 10.4 s.
- **Indexing the library**: 22 s in C, against 90 s in Python. All 69,576 ticks are bit-identical to the Python index.
- **`hdgl_stream send` / `recv`**: a 1 M-tick file (56 MB) crossed byte-identical at 23.5 MB on the wire.
