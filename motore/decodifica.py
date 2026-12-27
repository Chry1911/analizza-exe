"""Cerca testo e programmi nascosti con Base64 o XOR a un byte."""
import base64
import binascii
import re

ESCHE = (b"This program cannot", b"powershell", b"MpPreference")
MAX_XOR = 8 << 20


def _quota_testo(d):
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in d) / max(1, len(d))


def _leggibile(d):
    """Il testo decodificato, oppure None se sembra rumore."""
    if len(d) >= 8 and d[1:40:2].count(0) > len(d[1:40:2]) * 0.8:
        try:
            d = d[:len(d) // 2 * 2].decode("utf-16le").encode("utf-8")
        except UnicodeDecodeError:
            return None
    return d if len(d) >= 12 and _quota_testo(d[:4000]) > 0.95 else None


def xor(d, k):
    return d.translate(bytes(i ^ k for i in range(256)))


def base64_nascosto(testo, massimo=300):
    out = []
    for m in list(re.finditer(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}", testo))[:massimo]:
        s = m.group()
        try:
            d = base64.b64decode(s[:len(s) // 4 * 4])
        except (binascii.Error, ValueError):
            continue
        if d[:2] == b"MZ" and b"PE\0\0" in d[:4096]:
            out.append(("programma in Base64", d))
            continue
        t = _leggibile(d)
        if t:
            if len(set(t)) > 8:
                out.append(("testo in Base64", t))
        elif len(d) >= 60:
            for k in range(1, 256):
                t = _leggibile(xor(d[:400], k))
                if t and b" " in t and len(set(t)) > 8:
                    out.append((f"testo in Base64 e XOR {k}", _leggibile(xor(d, k)) or t))
                    break
    return out


def xor_nascosto(b):
    if len(b) > MAX_XOR:
        return []
    out = []
    for k in range(1, 256):
        if k == 0x20:  # cambia solo maiuscole e minuscole
            continue
        for esca in ESCHE:
            i = b.find(xor(esca, k))
            if i < 0:
                continue
            if esca is ESCHE[0]:
                d = xor(b[max(0, i - 78):], k)
                if d[:2] == b"MZ":
                    out.append((f"programma cifrato con XOR {k}", d))
                    break
            # Attorno all'esca si tiene solo la parte leggibile.
            vicino = xor(b[max(0, i - 2000):i + 4000], k)
            pezzi = [p for p in re.findall(rb"[\x09\x0a\x0d\x20-\x7e]{10,}", vicino) if esca in p]
            if pezzi:
                out.append((f"testo cifrato con XOR {k}", pezzi[0]))
                break
    return out[:20]
