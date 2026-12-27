"""Lettura della struttura dei programmi Windows (formato PE)."""
import math
import struct
from collections import Counter
from datetime import datetime, timezone

ARCHITETTURE = {0x14C: "32 bit", 0x8664: "64 bit", 0xAA64: "ARM64"}


def entropia(dati):
    """0 = tutto uguale, 8 = casuale (compresso o cifrato). Oltre 1 MB usa un campione."""
    if len(dati) > 1 << 20:
        dati = dati[::len(dati) // (1 << 20) + 1]
    n = len(dati)
    return -sum(c / n * math.log2(c / n) for c in Counter(dati).values()) if n else 0.0


def intestazione(b, base=0):
    """Posizione dell'intestazione PE, oppure None se non è un PE valido."""
    if b[base:base + 2] != b"MZ" or len(b) < base + 64:
        return None
    p = base + struct.unpack_from("<I", b, base + 60)[0]
    if p + 24 > len(b) or b[p:p + 4] != b"PE\0\0":
        return None
    macchina, sezioni = struct.unpack_from("<HH", b, p + 4)
    return p if macchina in ARCHITETTURE and 0 < sezioni <= 96 else None


def _sezioni(b, base, p):
    n = struct.unpack_from("<H", b, p + 6)[0]
    dim_opz = struct.unpack_from("<H", b, p + 20)[0]
    out = []
    for i in range(n):
        q = p + 24 + dim_opz + 40 * i
        if q + 40 > len(b):
            break
        vs, va, rs, rp = struct.unpack_from("<IIII", b, q + 8)
        out.append((b[q:q + 8].rstrip(b"\0").decode("latin1"), va, vs, rs, base + rp))
    return out


def dimensione(b, base):
    """Byte occupati dal PE che inizia a `base`, senza eventuali dati in coda."""
    p = intestazione(b, base)
    return max([rp + rs for _, _, _, rs, rp in _sezioni(b, base, p) if rs] or [base]) - base


def _importazioni(b, p, sezioni):
    opz = p + 24
    a64 = struct.unpack_from("<H", b, opz)[0] == 0x20B
    rva = struct.unpack_from("<I", b, opz + (112 if a64 else 96) + 8)[0]

    def off(r):
        for _, va, vs, rs, rp in sezioni:
            if va <= r < va + max(vs, rs):
                return rp + r - va
        raise ValueError("indirizzo fuori dal file")

    def testo(o):
        return b[o:b.index(b"\0", o, o + 512)].decode("latin1")

    out = {}
    if not rva:
        return out
    q = off(rva)
    largo = 8 if a64 else 4
    for _ in range(512):
        a = struct.unpack_from("<IIIII", b, q)
        if not a[3]:
            break
        nomi = out.setdefault(testo(off(a[3])).lower(), [])
        t = off(a[0] or a[4])
        for _ in range(4096):
            v = int.from_bytes(b[t:t + largo], "little")
            t += largo
            if not v:
                break
            nomi.append(f"#{v & 0xFFFF}" if v >> (largo * 8 - 1) else testo(off(v) + 2))
        q += 20
    return out


def analizza(b):
    p = intestazione(b)
    if p is None:
        return None
    macchina, _, data = struct.unpack_from("<HHI", b, p + 4)
    sez = _sezioni(b, 0, p)
    try:
        imp = _importazioni(b, p, sez)
    except (ValueError, struct.error, IndexError):
        imp = {}
    fine = max([rp + rs for _, _, _, rs, rp in sez if rs] or [0])
    try:
        quando = datetime.fromtimestamp(data, timezone.utc).strftime("%d/%m/%Y")
    except (OSError, ValueError, OverflowError):
        quando = "?"
    return {
        "architettura": ARCHITETTURE[macchina],
        "data_dichiarata": quando,
        "sezioni": [{"nome": n, "dimensione": rs, "entropia": round(entropia(b[rp:rp + rs]), 2)}
                    for n, _, _, rs, rp in sez],
        "importazioni": imp,
        "coda": max(0, len(b) - fine),
    }
