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

- **C hot path** (pack, unpack and gate): 84 M ticks/s with all ticks novel, and 135 M ticks/s with all ticks library hits.
- **UDP loopback, sender to receiver**, byte-exact on 2 M ticks:

  | Mix | Ticks a second | Wire bytes a tick |
  |---|---|---|
  | All novel | 0.64 M | 73.8 |
  | 90% library | 0.98 M | 24.1 |
  | 99% library | 0.98 M | 19.2 |

  The Python version this replaced ran 0.18–0.2 M ticks/s.
- **With 1 datagram in 50 withheld**: 0.40–0.86 M ticks/s, still byte-exact. Only the named epochs were sent again.
- **Indexing the library**: 22 s in C, against 90 s in Python. All 69,576 ticks are bit-identical to the Python index.
- **`hdgl_stream send` / `recv`**: a 1 M-tick file (56 MB) crossed in 1.09 s at 23.5 MB on the wire, and arrived identical.
