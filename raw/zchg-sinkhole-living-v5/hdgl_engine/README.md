# HDGL engine: shared generator, raw UDP

This engine is built from the "Pure analog-over-digital HDGL engine" directive (2026-12-11). Both ends hold the same generator and the same `discoveries.jsonl`. Only 16-byte Z[φ] coordinate headers cross the wire, plus 7-rung ladder floats when a waveform is novel. There is no TCP, no HTTP and no TLS.

| File | What it is |
|---|---|
| `hdgl_core.h/.c` → `libhdgl_core.so` | The hot path in C11, with no allocation:<br>• STEP / S, both norms, the ORACLE gate<br>• the Lucas trace and Yin⁻¹<br>• Q0.64 phase → 85 atoms<br>• batch pack / unpack |
| `hdgl_mesh_route.h` | The O(1) router: FIX, NULL, DUAL, STEP / S, ROT90 |
| `verify.c` | The directive's mandatory assertions and the router's |
| `bench.c` | The hot-path rate, measured in C alone |
| `hdgl_stream.py` | The cold path:<br>• library index and ladder synthesis<br>• the 182-slot table and epoch placement<br>• UDP batches and loss recovery<br>• the loopback benchmark |

```
make            # builds with -std=c11 -O3 -march=native -Wall -Wextra -Werror
./verify        # mandatory assertions
./bench         # hot-path rate
python3 hdgl_stream.py --selftest [--library discoveries.jsonl]
python3 hdgl_stream.py --bench --ticks 200000 [--drop-every 50]
```

Put `discoveries.jsonl` next to `hdgl_stream.py`; it is not committed because it is 387 MB. The first run indexes it into `discoveries.jsonl.hdglib`, which takes about 90 s. Without the file, the engine uses the unit RC ladders n = 1..300, built the same way.

## Wire, per tick (16 ticks to a datagram)

| Mode | Bytes | What crosses |
|---|---|---|
| 0 LibHit | 16 | The header only. (a, b) is one of the 182 unit-orbit points. Both ends hold the same table that maps each point to a library structure, and the receiver rebuilds the 14 floats itself. |
| 2 Sparse | 20 | The header plus a u32 discovery number, for one of the other 69,394 structures. That structure then takes the least recently used slot at both ends. |
| 1 Full7Rung | 72 | The header plus 14 float32, for a novel waveform. |
| 3 Dual | — | Not defined yet, so the receiver refuses it. |

A structure's own tick is computed from its transfer function H, with rung k listening at ω_k = φ^(k−3):
- amplitude = (√φ·0.92^φ)^k · |H(jω_k)|
- delay = k·2π/φ² + arg H(jω_k)

## What building it showed

1. **The Lucas trace repeats every 60 epochs.** Mod 2⁶¹−1, s → s²−2 runs in cycles of 60, whatever the seed, because 2 has order 60 there. Some seeds fall to the fixed point 2 instead. Seed 4 (Lucas–Lehmer) gets there after 61 steps, and the 123456789 in the mandatory assertion after 60.
   - So s alone names an epoch only modulo 60.
   - The first tick of each datagram is therefore never Mode 0. Its (a, b) is the clock point (k div 60) mod 182, and with s that places the datagram among 10,920 epochs.
   - The sender stays within half that span of what the receiver has applied.
2. **The ORACLE gate (N_φ = ±1) admits only consecutive Fibonacci pairs.** That is 182 points inside int32. So a 16-byte Mode 0 header can name 182 structures, and the rest go as Mode 2.
   - In discoveries.jsonl, only 124 structures have H(1) on the orbit, at 25 distinct points. Those 25 sit at their natural coordinates in the table.
3. **Bit flips.** Every single-bit flip in a header was refused: 2048 of 2048, using the gate, the trace chain, the clock point and the exact datagram length together.
   - The ladder floats have no check at all: 0 of 4032 flips were refused.
   - Nothing here is secret, so anyone who knows the algebra can write a valid header. The gate catches damage, not forgery.
4. **Yin⁻¹ names what was lost, but cannot recreate it.** The receiver lists the exact missing epochs, and the sender resends only those. Content that never arrived has to be sent again.
5. **The directive's `hdgl_air_unstep` is not the inverse of STEP.** It maps (a, b) to (a+b, a+2b). I kept it as written. Rewinding the lattice uses `hdgl_unstep`, which maps (a, b) to (b, a−b).

## Measured (WSL2, one core each side)

- **C hot path** (pack, unpack and gate): 77 M ticks/s with all ticks novel, and 132 M ticks/s with all ticks library hits (16 B a tick).
- **UDP loopback through Python**: 180–200 k ticks/s, byte-exact against SHA-256.
  - Wire cost: 73.8 B a tick when all ticks are novel, 24.2 B at 90% library ticks, and 19.2 B at 99%.
  - With 1 datagram in 50 withheld, 150–183 k ticks/s, still byte-exact. Only the named epochs were sent again.
- Python is the limit on the loopback, not the wire.
