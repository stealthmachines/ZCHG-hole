#!/usr/bin/env python3
"""hdgl_stream.py - cold path of the HDGL engine (Josef's directive of
2026-12-11): discoveries.jsonl indexing, 7-rung ladder synthesis, and
batched raw-UDP streaming over libhdgl_core.so.

What crosses the wire, per tick (16 ticks to a datagram):
  Mode 0  LibHit    16 B   header only. Its (a, b) names one of the 182
                           unit-orbit points; both ends hold the same
                           182-slot table of library structures, so the
                           receiver rebuilds the 14 floats itself.
  Mode 2  Sparse    20 B   header + u32 discovery number: a library
                           structure that is not in the table. It then
                           takes the least recently used slot at both ends.
  Mode 1  Full7Rung 72 B   header + 14 float32: a novel waveform.

The header's s is the Lucas epoch trace s(k+1) = s(k)^2 - 2 mod 2^61-1 from
s(0) = 3. Mod 2^61-1 that chain repeats every 60 steps (any seed: 2 has
order 60 there), so s names an epoch only up to 60. The first tick of
every datagram is therefore never Mode 0: its (a, b) is the clock point
(k div 60) mod 182, which with s places the datagram among 10920 epochs.
Each later tick must continue the chain (checked backwards with Yin^-1).
The receiver names every lost epoch and asks only for those again. Every
header must pass the ORACLE gate.

  python3 hdgl_stream.py --selftest
  python3 hdgl_stream.py --bench [--library discoveries.jsonl] [--ticks N]
"""
import argparse, cmath, collections, ctypes, hashlib, json, math, multiprocessing as mp
import os, random, socket, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
PHI = (1.0 + math.sqrt(5.0)) / 2.0
GOLDEN_ANGLE = 2.0 * math.pi / (PHI * PHI)
M61 = (1 << 61) - 1
BATCH = 16
MODE_LIB, MODE_FULL, MODE_SPARSE = 0, 1, 2
TICK_BYTES = 56


class Xi(ctypes.Structure):
    _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("s", ctypes.c_uint64)]


class LadderTick(ctypes.Structure):
    _fields_ = [("amp", ctypes.c_float * 7), ("delay", ctypes.c_float * 7)]


def load_core():
    so = os.path.join(HERE, "libhdgl_core.so")
    src = os.path.join(HERE, "hdgl_core.c")
    if not os.path.exists(so) or os.path.getmtime(so) < os.path.getmtime(src):
        subprocess.run(["make", "-C", HERE, "libhdgl_core.so"], check=True, stdout=subprocess.DEVNULL)
    lib = ctypes.CDLL(so)
    P = ctypes.POINTER
    sig = {
        "hdgl_norm_phi": ([P(Xi)], ctypes.c_int64),
        "hdgl_norm_e": ([P(Xi)], ctypes.c_int64),
        "hdgl_oracle_collapse": ([P(Xi), ctypes.c_int64], ctypes.c_bool),
        "hdgl_fire_step": ([P(Xi)], None),
        "hdgl_air_unstep": ([P(Xi)], None),
        "hdgl_trace_next": ([ctypes.c_uint64], ctypes.c_uint64),
        "hdgl_trace_prev": ([ctypes.c_uint64], ctypes.c_uint64),
        "hdgl_psi_atom_index": ([P(Xi)], ctypes.c_uint8),
        "hdgl_pack_batch": ([ctypes.c_char_p, ctypes.c_size_t, P(Xi), P(ctypes.c_uint8),
                             P(LadderTick), ctypes.c_size_t], ctypes.c_size_t),
        "hdgl_pack_batch_ex": ([ctypes.c_char_p, ctypes.c_size_t, P(Xi), P(ctypes.c_uint8),
                                P(LadderTick), P(ctypes.c_uint32), ctypes.c_size_t], ctypes.c_size_t),
        "hdgl_unpack_batch": ([ctypes.c_char_p, ctypes.c_size_t, P(Xi), P(ctypes.c_uint8),
                               P(LadderTick), P(ctypes.c_uint32), ctypes.c_size_t], ctypes.c_long),
        "hdgl_epoch_gap": ([ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32], ctypes.c_uint32),
        "hdgl_orbit_count": ([], ctypes.c_size_t),
        "hdgl_orbit_point": ([ctypes.c_size_t, P(Xi)], ctypes.c_bool),
        "run_hdgl_self_verification": ([], None),
    }
    for name, (args, res) in sig.items():
        f = getattr(lib, name)
        f.argtypes, f.restype = args, res
    lib.run_hdgl_self_verification()
    return lib


# --------------------------------------------------------------- the library

def synth_ladder(atom_idx, r=0.92):
    """The directive's synthesis from an atom index alone (85 waveforms)."""
    out = []
    for k in range(7):
        out.append(((math.sqrt(PHI) * (r ** PHI)) ** k) * (1.0 + atom_idx / 85.0))
    for k in range(7):
        out.append((k * GOLDEN_ANGLE + atom_idx) % (2.0 * math.pi))
    return struct.pack("<14f", *out)


def structure_ladder(num, den, r=0.92):
    """A structure's own 7-rung tick: rung k listens at w_k = phi^(k-3);
    amplitude = (sqrt(phi) r^phi)^k |H(j w_k)|, delay = golden-angle offset
    k*2pi/phi^2 plus the phase of H(j w_k)."""
    amps, dels = [], []
    for k in range(7):
        s = 1j * PHI ** (k - 3)
        n = sum(c * s ** i for i, c in enumerate(num))
        d = sum(c * s ** i for i, c in enumerate(den))
        h = n / d if d else complex(0.0)
        amps.append(((math.sqrt(PHI) * (r ** PHI)) ** k) * abs(h))
        dels.append((k * GOLDEN_ANGLE + cmath.phase(h)) % (2.0 * math.pi))
    return struct.pack("<14f", *amps, *dels)


def frac_exact(x):
    p, _, q = x.partition("/")
    return int(p), int(q or 1)


class Library:
    """discoveries.jsonl, indexed once into a binary cache next to it:
    per structure its discovery number, H(1) coordinate and 56-byte tick."""

    MAGIC = b"HDGLIB1\0"

    def __init__(self, numbers, coords, ticks):
        self.numbers = numbers                    # index -> discovery number
        self.coords = coords                      # index -> (a, b) of H(1), reduced
        self.ticks = ticks                        # index -> 56 bytes
        self.by_number = {n: i for i, n in enumerate(numbers)}
        self.by_tick = {}
        for i, t in enumerate(ticks):
            self.by_tick.setdefault(t, i)

    @classmethod
    def load(cls, path):
        cache = path + ".hdglib"
        if os.path.exists(cache) and os.path.getmtime(cache) >= os.path.getmtime(path):
            return cls._read_cache(cache)
        from fractions import Fraction
        numbers, coords, ticks = [], [], []
        with open(path) as f:
            for line in f:
                row = json.loads(line)
                tf = row["transfer_function"]
                numf = [Fraction(*frac_exact(c)) for c in tf["numerator"]]
                denf = [Fraction(*frac_exact(c)) for c in tf["denominator"]]
                # coefficients grow past float range: scale N and D alike
                scale = max(abs(c) for c in numf + denf) or Fraction(1)
                num = [float(c / scale) for c in numf]
                den = [float(c / scale) for c in denf]
                h1, d1 = sum(numf, Fraction(0)), sum(denf, Fraction(0))
                q = h1 / d1 if d1 else Fraction(0)
                numbers.append(int(row["discovery_number"]))
                coords.append((q.numerator, q.denominator))
                ticks.append(structure_ladder(num, den))
        lib = cls(numbers, coords, ticks)
        with open(cache, "wb") as f:
            f.write(cls.MAGIC + struct.pack("<I", len(numbers)))
            for n, (a, b), t in zip(numbers, coords, ticks):
                fits = abs(a) < 2 ** 31 and abs(b) < 2 ** 31
                f.write(struct.pack("<Iii", n, a if fits else 0, b if fits else 0) + t)
        return lib

    @classmethod
    def _read_cache(cls, cache):
        with open(cache, "rb") as f:
            data = f.read()
        assert data[:8] == cls.MAGIC
        (count,) = struct.unpack_from("<I", data, 8)
        numbers, coords, ticks, off = [], [], [], 12
        for _ in range(count):
            n, a, b = struct.unpack_from("<Iii", data, off)
            numbers.append(n); coords.append((a, b)); ticks.append(data[off + 12:off + 68])
            off += 68
        return cls(numbers, coords, ticks)

    @classmethod
    def builtin(cls, count=300):
        """Without discoveries.jsonl: the unit RC ladders n = 1..count, built
        exactly as the library builds them (R0 = C0 = gamma = rho = 1)."""
        numbers, coords, ticks = [], [], []
        num, den = [1, 1], [0, 1]
        for n in range(1, count + 1):
            from fractions import Fraction
            q = Fraction(sum(num), sum(den))
            numbers.append(n); coords.append((q.numerator, q.denominator))
            ticks.append(structure_ladder(num, den))
            # next section of the unit ladder: N' = N(1+s) + sD... kept simple:
            # the continuant recurrence of the series-R / shunt-C ladder
            num, den = _ladder_next(num, den)
        return cls(numbers, coords, ticks)


def _ladder_next(num, den):
    # Z_{n+1} = 1 + 1/(s + 1/Z_n): one more series R and shunt C section.
    # With Z_n = N/D: Z_{n+1} = (sN + D + N) / (sN + D).
    sN = [0] + num
    sND = [x + y for x, y in _zip_pad(sN, den)]
    newnum = [x + y for x, y in _zip_pad(sND, num)]
    return newnum, sND


def _zip_pad(a, b):
    n = max(len(a), len(b))
    return zip(a + [0] * (n - len(a)), b + [0] * (n - len(b)))


class SlotTable:
    """The 182 unit-orbit coordinates, each holding one library structure.
    Both ends start from the same table and apply the same update for every
    library tick, in epoch order: used structures move to the back; a
    structure that arrives by number (Mode 2) takes the front slot."""

    def __init__(self, core, lib):
        n = core.hdgl_orbit_count()
        self.points = []
        for k in range(n):
            p = Xi()
            core.hdgl_orbit_point(k, ctypes.byref(p))
            self.points.append((p.a, p.b))
        self.point_index = {pt: k for k, pt in enumerate(self.points)}
        slots = [None] * n
        taken = set()
        # a structure whose H(1) lies on the orbit sits at its own coordinate
        for i, c in enumerate(lib.coords):
            k = self.point_index.get(c)
            if k is not None and slots[k] is None:
                slots[k] = i; taken.add(i)
        it = (i for i in range(len(lib.numbers)) if i not in taken)
        for k in range(n):
            if slots[k] is None:
                slots[k] = next(it, None)
        self.slot_of = {s: k for k, s in enumerate(slots) if s is not None}
        self.lru = collections.OrderedDict((k, slots[k]) for k in range(n) if slots[k] is not None)

    def lookup(self, structure):
        return self.slot_of.get(structure)

    def touch(self, slot):
        self.lru.move_to_end(slot)

    def admit(self, structure):
        slot, old = next(iter(self.lru.items()))
        del self.slot_of[old]
        self.slot_of[structure] = slot
        self.lru[slot] = structure
        self.lru.move_to_end(slot)
        return slot

    def structure_at(self, coord):
        k = self.point_index.get(coord)
        return None if k is None else self.lru.get(k)


class Clock:
    """The shared generator: epoch k has trace s(k) (period 60) and clock
    point (k div 60) mod 182 on the unit orbit."""

    def __init__(self, core, table):
        self.core, self.points = core, table.points
        self.cycle = [3]
        while True:
            nxt = core.hdgl_trace_next(self.cycle[-1])
            if nxt == self.cycle[0]:
                break
            self.cycle.append(nxt)
        self.period = len(self.cycle)                  # 60 for s(0) = 3
        self.position = {v: i for i, v in enumerate(self.cycle)}
        self.span = self.period * len(self.points)     # 10920
        self._idx = {pt: i for i, pt in enumerate(self.points)}

    def s(self, k):
        return self.cycle[k % self.period]

    def point(self, k):
        return self.points[(k // self.period) % len(self.points)]

    def place(self, coord, s, near):
        """The epoch with this clock point and trace that lies nearest `near`."""
        r = self.position.get(s)
        idx = self._idx.get(coord)
        if r is None or idx is None:
            return None
        base = idx * self.period + r                   # epoch mod span
        return base + ((near - base + self.span // 2) // self.span) * self.span


# ------------------------------------------------------------------ sender

class Encoder:
    def __init__(self, core, lib):
        self.core, self.lib = core, lib
        self.table = SlotTable(core, lib)
        self.clock = Clock(core, self.table)
        self.k = 0
        self.counts = [0, 0, 0]

    def encode(self, tick_bytes):
        """One 56-byte ladder tick -> (mode, coord, payload bytes)."""
        k = self.k; self.k += 1
        i = self.lib.by_tick.get(tick_bytes)
        if i is not None:
            slot = self.table.lookup(i)
            if slot is not None and k % BATCH == 0:   # a datagram's first tick locates it
                self.table.touch(slot)
                self.counts[MODE_SPARSE] += 1
                return k, MODE_SPARSE, self.clock.point(k), struct.pack("<I", self.lib.numbers[i])
            if slot is not None:
                self.table.touch(slot)
                self.counts[MODE_LIB] += 1
                return k, MODE_LIB, self.table.points[slot], b""
            self.table.admit(i)
            self.counts[MODE_SPARSE] += 1
            return k, MODE_SPARSE, self.clock.point(k), struct.pack("<I", self.lib.numbers[i])
        self.counts[MODE_FULL] += 1
        return k, MODE_FULL, self.clock.point(k), tick_bytes


def pack(core, clock, items):
    """items: [(k, mode, coord, payload)] -> one datagram, through the C packer."""
    n = len(items)
    pts, modes = (Xi * n)(), (ctypes.c_uint8 * n)()
    ticks, refs = (LadderTick * n)(), (ctypes.c_uint32 * n)()
    for j, (k, mode, (a, b), payload) in enumerate(items):
        pts[j] = Xi(a, b, clock.s(k))
        modes[j] = mode
        if mode == MODE_FULL:
            ctypes.memmove(ctypes.addressof(ticks) + j * TICK_BYTES, payload, TICK_BYTES)
        elif mode == MODE_SPARSE:
            refs[j] = struct.unpack("<I", payload)[0]
    buf = ctypes.create_string_buffer(n * 72)
    used = core.hdgl_pack_batch_ex(buf, len(buf), pts, modes, ticks, refs, n)
    return buf.raw[:used]


# ---------------------------------------------------------------- receiver

class Decoder:
    def __init__(self, core, lib):
        self.core, self.lib = core, lib
        self.table = SlotTable(core, lib)
        self.clock = Clock(core, self.table)
        self.next_k = 0            # next epoch to apply
        self.high_k = -1           # highest epoch seen
        self.pending = {}          # k -> (mode, coord, payload)
        self.out = []
        self.rejected = 0

    def receive(self, datagram):
        n = BATCH
        pts, modes = (Xi * n)(), (ctypes.c_uint8 * n)()
        ticks, refs = (LadderTick * n)(), (ctypes.c_uint32 * n)()
        got = self.core.hdgl_unpack_batch(datagram, len(datagram), pts, modes, ticks, refs, n)
        if got <= 0 or modes[0] not in (MODE_FULL, MODE_SPARSE):
            self.rejected += 1                           # ORACLE gate, or no clock to place it
            return False
        # the sender keeps every epoch within half a span of our next one
        k0 = self.clock.place((pts[0].a, pts[0].b), pts[0].s, self.next_k)
        if k0 is None:
            self.rejected += 1
            return False
        accepted = []
        for j in range(got):
            k, mode, coord = k0 + j, modes[j], (pts[j].a, pts[j].b)
            if pts[j].s != self.clock.s(k):              # off the epoch chain
                self.rejected += 1
                return False
            if j:                                        # Yin^-1: s(k) rewinds to +-s(k-1)
                back = self.core.hdgl_trace_prev(pts[j].s)
                if back != pts[j - 1].s and back != M61 - pts[j - 1].s:
                    self.rejected += 1
                    return False
            if mode not in (MODE_LIB, MODE_FULL, MODE_SPARSE) or \
               (mode != MODE_LIB and coord != self.clock.point(k)):
                self.rejected += 1                       # Mode 3 undefined, or wrong clock point
                return False
            payload = (ctypes.string_at(ctypes.addressof(ticks) + j * TICK_BYTES, TICK_BYTES)
                       if mode == MODE_FULL else refs[j] if mode == MODE_SPARSE else None)
            accepted.append((k, (mode, coord, payload)))
        for k, item in accepted:
            if k >= self.next_k and k not in self.pending:
                self.pending[k] = item
                self.high_k = max(self.high_k, k)
        self.apply()
        return True

    def apply(self):
        while self.next_k in self.pending:
            mode, coord, payload = self.pending.pop(self.next_k)
            if mode == MODE_FULL:
                self.out.append(payload)
            elif mode == MODE_SPARSE:
                i = self.lib.by_number[payload]
                slot = self.table.lookup(i)
                if slot is not None:
                    self.table.touch(slot)
                else:
                    self.table.admit(i)
                self.out.append(self.lib.ticks[i])
            else:
                slot = self.table.point_index[coord]
                self.table.touch(slot)
                self.out.append(self.lib.ticks[self.table.lru[slot]])
            self.next_k += 1

    def missing(self):
        return [k for k in range(self.next_k, self.high_k) if k not in self.pending]


# --------------------------------------------------------------- the stream

def make_stream(lib, count, hit, hot, seed=7):
    """count ladder ticks: `hit` of them library structures (most from a hot
    set of `hot`, the rest from the whole library), the others novel."""
    rnd = random.Random(seed)
    hot_set = [rnd.randrange(len(lib.ticks)) for _ in range(hot)]
    out = []
    for _ in range(count):
        if rnd.random() < hit:
            i = rnd.choice(hot_set) if rnd.random() < 0.9 else rnd.randrange(len(lib.ticks))
            out.append(lib.ticks[i])
        else:
            out.append(struct.pack("<14f", *[rnd.uniform(0.0, 2.0) for _ in range(7)],
                                   *[rnd.uniform(0.0, 2.0 * math.pi) for _ in range(7)]))
    return out


def receiver_proc(libpath, port_q, result_q, count):
    core = load_core()
    lib = Library.load(libpath) if libpath else Library.builtin()
    dec = Decoder(core, lib)
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    rx.bind(("127.0.0.1", 0))
    port_q.put(rx.getsockname()[1])
    rx.settimeout(0.02)
    sender, nacks, last_nack, last_rx = None, 0, 0.0, time.perf_counter()
    t_first = None
    last_ack = 0.0
    while dec.next_k < count:
        try:
            data, sender = rx.recvfrom(4096)
            last_rx = time.perf_counter()
            if t_first is None:
                t_first = time.perf_counter()
            dec.receive(data)
        except socket.timeout:
            pass
        now = time.perf_counter()
        if sender and now - last_ack > 0.005:
            rx.sendto(b"A" + struct.pack("<Q", dec.next_k), sender)   # where we are
            last_ack = now
        if sender and dec.high_k >= dec.next_k and now - last_nack > 0.02:
            lost = dec.missing()[:128]
            if lost:
                rx.sendto(b"N" + struct.pack("<%dQ" % len(lost), *lost), sender)   # epochs
                nacks += len(lost)
            last_nack = now
        if sender and dec.high_k + 1 < count and now - last_rx > 0.05 and now - last_nack > 0.05:
            # the tail went missing: ask from the next epoch on
            rx.sendto(b"T" + struct.pack("<Q", dec.high_k + 1), sender)
            last_nack = now
    t_end = time.perf_counter()
    for _ in range(5):
        rx.sendto(b"D", sender)
    digest = hashlib.sha256(b"".join(dec.out)).hexdigest()
    result_q.put({"digest": digest, "seconds": t_end - (t_first or t_end), "nacked": nacks,
                  "rejected": dec.rejected})


def run_loopback(libpath, count, hit, hot, drop_every):
    core = load_core()
    lib = Library.load(libpath) if libpath else Library.builtin()
    stream = make_stream(lib, count, hit, hot)
    want = hashlib.sha256(b"".join(stream)).hexdigest()
    port_q, result_q = mp.Queue(), mp.Queue()
    p = mp.Process(target=receiver_proc, args=(libpath, port_q, result_q, count))
    p.start()
    port = port_q.get()
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 << 20)
    tx.setblocking(False)
    dest = ("127.0.0.1", port)
    enc = Encoder(core, lib)
    ring = []                     # epoch -> encoded item, for asked-again epochs
    wire = dropped = resent = datagrams = 0
    acked = 0
    window = enc.clock.span // 2 - 4 * BATCH   # epochs stay placeable at the receiver

    def serve_requests():
        nonlocal wire, resent, datagrams, acked
        done = False
        while True:
            try:
                msg, _ = tx.recvfrom(65536)
            except (BlockingIOError, InterruptedError):
                return done
            if msg[:1] == b"D":
                done = True
            elif msg[:1] == b"A":
                acked = max(acked, struct.unpack("<Q", msg[1:9])[0])
            elif msg[:1] in (b"N", b"T"):
                if msg[:1] == b"N":
                    want = struct.unpack("<%dQ" % ((len(msg) - 1) // 8), msg[1:])
                else:
                    (k0,) = struct.unpack("<Q", msg[1:9])
                    want = range(k0, len(ring))
                # resend whole datagrams as first sent, so each keeps its clock tick
                starts = sorted({k - k % BATCH for k in want if k < len(ring)})
                for k in starts:
                    dg = pack(core, enc.clock, ring[k:k + BATCH])
                    _send(tx, dg, dest)
                    wire += len(dg) + 28; resent += len(ring[k:k + BATCH]); datagrams += 1

    t0 = time.perf_counter()
    batch = []
    for n, tick in enumerate(stream):
        while n - acked >= window:
            serve_requests()
            time.sleep(0.0002)
        item = enc.encode(tick)
        ring.append(item)
        batch.append(item)
        if len(batch) == BATCH or n == count - 1:
            dg = pack(core, enc.clock, batch)
            datagrams += 1
            if drop_every and datagrams % drop_every == 0:
                dropped += len(batch)               # injected loss: never sent
            else:
                _send(tx, dg, dest)
                wire += len(dg) + 28
            batch = []
            if datagrams % 64 == 0:
                serve_requests()
    while not serve_requests():
        time.sleep(0.001)
    t_send = time.perf_counter() - t0
    res = result_q.get()
    p.join()
    res.update(ok=res["digest"] == want, ticks=count, seconds_total=t_send, wire=wire,
               dropped=dropped, resent=resent, counts=enc.counts, datagrams=datagrams)
    return res


def _send(sock, dg, dest):
    while True:
        try:
            sock.sendto(dg, dest)
            return
        except BlockingIOError:
            time.sleep(0.0002)


# --------------------------------------------------------------- checks

def bitflip_report(core, lib):
    """Flip every bit of every header in one batch, and every bit of a
    Mode 1 ladder: how many flips does the receiver refuse?"""
    enc = Encoder(core, lib)
    stream = make_stream(lib, BATCH, 0.5, 8, seed=3)
    items = [enc.encode(t) for t in stream]
    dg = pack(core, enc.clock, items)
    base = Decoder(core, lib)
    assert base.receive(dg) and b"".join(base.out) == b"".join(stream)
    hdr_total = hdr_caught = body_total = body_caught = 0
    offsets, off = [], 0
    for it in items:
        offsets.append((off, it[1])); off += 16 + (56 if it[1] == MODE_FULL else 4 if it[1] == MODE_SPARSE else 0)
    for off, mode in offsets:
        span = [(off, 16, True)] + ([(off + 16, 56, False)] if mode == MODE_FULL else [])
        for start, length, is_hdr in span:
            for bit in range(length * 8):
                bad = bytearray(dg)
                bad[start + bit // 8] ^= 1 << (bit % 8)
                d = Decoder(core, lib)
                d.receive(bytes(bad))
                caught = d.rejected > 0 or d.next_k != BATCH or b"".join(d.out) != b"".join(stream)
                refused = d.rejected > 0 or d.next_k < BATCH
                if is_hdr:
                    hdr_total += 1; hdr_caught += refused
                else:
                    body_total += 1; body_caught += refused
    return hdr_total, hdr_caught, body_total, body_caught


def selftest(libpath):
    core = load_core()
    lib = Library.load(libpath) if libpath else Library.builtin()
    # the directive's struct sizes, via the C packer
    enc = Encoder(core, lib)
    one = lambda mode, payload: pack(core, enc.clock, [(0, mode, enc.clock.point(0), payload)])
    assert len(one(MODE_LIB, b"")) == 16
    assert len(one(MODE_FULL, b"\0" * 56)) == 72
    assert len(one(MODE_SPARSE, struct.pack("<I", 1))) == 20
    assert enc.clock.period == 60 and enc.clock.span == 10920
    # Mode 0, 1 and 2 through a real UDP socket pair; datagrams 3..8 (96
    # ticks, more than one trace period) never arrive the first time
    stream = make_stream(lib, 160, 0.6, 12)
    tx, rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0)); rx.settimeout(2)
    items = [enc.encode(t) for t in stream]
    dec = Decoder(core, lib)
    lost = []
    for i in range(0, len(items), BATCH):
        if 32 <= i < 128:
            lost.append(items[i:i + BATCH]); continue
        tx.sendto(pack(core, enc.clock, items[i:i + BATCH]), rx.getsockname())
        dec.receive(rx.recvfrom(4096)[0])
    assert dec.next_k == 32 and dec.high_k == 159
    assert dec.missing() == list(range(32, 128))          # exactly the lost epochs
    for group in reversed(lost):                          # resent out of order
        tx.sendto(pack(core, enc.clock, group), rx.getsockname())
        dec.receive(rx.recvfrom(4096)[0])
    assert dec.next_k == 160 and b"".join(dec.out) == b"".join(stream)
    print("PASS: %d ticks (lib %d / full %d / sparse %d), 6 datagrams lost, the 96 epochs named, "
          "resent backwards, stream byte-exact" % ((len(stream),) + tuple(enc.counts)))
    h, hc, b, bc = bitflip_report(core, lib)
    print("PASS: header bit flips refused %d / %d; ladder-float bit flips refused %d / %d" % (hc, h, bc, b))
    assert hc == h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--library", default=os.path.join(HERE, "discoveries.jsonl"))
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--ticks", type=int, default=200000)
    ap.add_argument("--drop-every", type=int, default=0)
    a = ap.parse_args()
    libpath = a.library if os.path.exists(a.library) else None
    t = time.perf_counter()
    lib = Library.load(libpath) if libpath else Library.builtin()
    print("library: %d structures (%s), indexed in %.1fs"
          % (len(lib.ticks), os.path.basename(libpath) if libpath else "built-in unit ladders",
             time.perf_counter() - t))
    if a.selftest or not a.bench:
        selftest(libpath)
    if a.bench:
        print("%-22s %9s %10s %9s %8s %10s %7s" % ("mix", "ticks/s", "B/tick", "lib/sp/full",
                                                     "dropped", "asked+sent", "exact"))
        for name, hit, drop in (("all novel", 0.0, a.drop_every), ("50% library", 0.5, a.drop_every),
                                ("90% library", 0.9, a.drop_every), ("99% library", 0.99, a.drop_every)):
            r = run_loopback(libpath, a.ticks, hit, 150, drop)
            c = r["counts"]
            print("%-22s %9.0f %10.1f %4d/%d/%d %8d %10d %7s" % (
                name, r["ticks"] / r["seconds_total"], r["wire"] / r["ticks"],
                round(100 * c[0] / r["ticks"]), round(100 * c[2] / r["ticks"]), round(100 * c[1] / r["ticks"]),
                r["dropped"], r["resent"], "yes" if r["ok"] else "NO"))


if __name__ == "__main__":
    main()
