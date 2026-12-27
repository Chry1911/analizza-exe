"""Apre archivi e installer tenendo il contenuto in memoria. Nulla viene mai eseguito."""
import hashlib
import lzma
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import zlib

from . import pe

SENZA_FINESTRA = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MAX_FILE = 256 << 20
MAX_TOTALE = 600 << 20
MAX_VOCI = 400
NON_CONTENITORI = {"PE", "COFF", "ELF", "MachO", "TE"}


def trova_7zip():
    for p in (shutil.which("7z"), r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
        if p and os.path.isfile(p):
            return p
    return None


def _esegui(args, limite, secondi=90):
    """Legge l'uscita di 7-Zip fermandosi a `limite` byte (difesa dalle bombe di decompressione)."""
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         creationflags=SENZA_FINESTRA)
    timer = threading.Timer(secondi, p.kill)
    timer.start()
    try:
        dati = p.stdout.read(limite + 1)
        if len(dati) > limite:
            p.kill()
        p.stdout.close()
        return dati[:limite], p.wait()
    finally:
        timer.cancel()


def _in_cartella(comando, percorso, attesi, avvisi):
    """Per i formati senza dimensioni (NSIS): un'unica estrazione in una cartella temporanea, poi cancellata."""
    out, totale, bloccati = [], 0, 0
    cartella = tempfile.mkdtemp(prefix="analisi_")
    try:
        p = subprocess.Popen(comando + ["-o" + cartella, "--", percorso], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=SENZA_FINESTRA)
        fine = time.monotonic() + 90
        while p.poll() is None:
            pesante = sum(e.stat().st_size for e in _file_in(cartella)) > MAX_TOTALE
            if pesante or time.monotonic() > fine:
                p.kill()
                p.wait()
                avvisi.append("Contenitore troppo grande o troppo lento da aprire: ne ho visto solo una parte.")
                break
            time.sleep(0.2)
        for e in _file_in(cartella):
            nome = os.path.relpath(e.path, cartella)
            if len(out) >= MAX_VOCI or totale > MAX_TOTALE:
                break
            try:
                with open(e.path, "rb") as f:
                    dati = f.read(MAX_FILE)
            except OSError:  # di solito l'antivirus, che impedisce la lettura
                dati, bloccati = None, bloccati + 1
            totale += len(dati or b"")
            out.append((nome, dati))
    finally:
        shutil.rmtree(cartella, ignore_errors=True)
    if bloccati:
        avvisi.append(f"{bloccati} file interni non si sono lasciati leggere: probabilmente li ha bloccati l'antivirus.")
    if len(out) < min(attesi, MAX_VOCI):
        avvisi.append(f"Ho letto {len(out)} file interni su {attesi}.")
    return out, avvisi


def _file_in(cartella):
    """Tutti i file della cartella, senza seguire i collegamenti."""
    try:
        for e in os.scandir(cartella):
            if e.is_dir(follow_symlinks=False):
                yield from _file_in(e.path)
            elif e.is_file(follow_symlinks=False):
                yield e
    except OSError:
        return


def apri_7zip(percorso, password=""):
    """Ritorna (tipo, [(nome, dati o None)], avvisi)."""
    exe = trova_7zip()
    if not exe:
        return None, [], ["7-Zip non è installato: archivi e installer NSIS non sono stati aperti."]
    pw = "-p" + password
    testo, _ = _esegui([exe, "l", "-slt", "-sccUTF-8", pw, "--", percorso], 32 << 20)
    testo = testo.decode("utf-8", "replace").replace("\r", "")
    testa, _, corpo = testo.partition("\n----------\n")
    tipi = re.findall(r"^Type = (.+)$", testa, re.M)
    if not tipi:
        with open(percorso, "rb") as f:
            inizio = f.read(6)
        if inizio.startswith((b"7z\xbc\xaf", b"Rar!", b"PK\x03\x04")):
            return "archivio", [], ["L'archivio non si apre: è danneggiato oppure serve la password."]
        return None, [], []
    tipo = tipi[-1]
    if tipo in NON_CONTENITORI:
        return None, [], []
    voci = []
    for blocco in corpo.split("\n\n"):
        c = dict(re.findall(r"^(\w[\w ]*) = (.*)$", blocco, re.M))
        if "Path" in c and c.get("Folder") != "+" and not c.get("Attributes", "").startswith("D"):
            voci.append(c)
    avvisi = []
    if len(voci) > MAX_VOCI:
        avvisi.append(f"Un contenitore ha {len(voci)} file: ne ho aperti solo {MAX_VOCI}.")
    # Tentativo veloce: un solo flusso con tutti i file, tagliato con le dimensioni dell'elenco.
    dim = [int(v["Size"]) if v.get("Size", "").isdigit() else None for v in voci]
    if voci and len(voci) <= MAX_VOCI and None not in dim and sum(dim) <= MAX_TOTALE:
        dati, esito = _esegui([exe, "x", "-so", pw, "--", percorso], MAX_TOTALE)
        if esito == 0 and len(dati) == sum(dim):
            out, o = [], 0
            for v, n in zip(voci, dim):
                out.append((v["Path"], dati[o:o + n]))
                o += n
            if all(zlib.crc32(d) == int(v["CRC"], 16) for v, (_, d) in zip(voci, out) if v.get("CRC")):
                return tipo, out, avvisi
    if len(voci) > 8 and not any(v.get("Encrypted") == "+" for v in voci):
        return tipo, *_in_cartella([exe, "x", "-y", "-aou", pw], percorso, len(voci), avvisi)
    out, totale = [], 0
    for v in voci[:MAX_VOCI]:
        dati, esito = b"", 1
        if totale < MAX_TOTALE:
            # -spd: i nomi sono testo, non caratteri jolly
            dati, esito = _esegui([exe, "x", "-so", "-spd", pw, "--", percorso, v["Path"]], MAX_FILE, 30)
        totale += len(dati)
        out.append((v["Path"], dati if esito == 0 else None))
    chiusi = sum(d is None for _, d in out)
    if chiusi:
        cifrati = any(v.get("Encrypted") == "+" for v in voci)
        avvisi.append(f"{chiusi} file interni non aperti" + (": serve la password giusta." if cifrati else "."))
    return tipo, out, avvisi


# ---- Inno Setup -----------------------------------------------------------

def _lzma1(d):
    p = d[0]
    f = {"id": lzma.FILTER_LZMA1, "lc": p % 9, "lp": p // 9 % 5, "pb": p // 45,
         "dict_size": max(4096, min(struct.unpack_from("<I", d, 1)[0], 1 << 28))}
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[f]).decompress(d[5:], MAX_TOTALE)


def _lzma2(d):
    f = {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 28}
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[f]).decompress(d[1:], MAX_TOTALE)


def _zlib(d):
    return zlib.decompressobj().decompress(d, MAX_TOTALE)


def _blocco(b, o):
    crc, n, compresso = struct.unpack_from("<IIB", b, o)
    if zlib.crc32(b[o + 4:o + 9]) != crc:
        raise ValueError("versione di Inno Setup non supportata")
    o += 9
    fine, r = o + n, bytearray()
    while o < fine:
        d = b[o + 4:min(fine, o + 4 + 4096)]
        r += d
        o += 4 + len(d)
    return (_lzma1(bytes(r)) if compresso else bytes(r)), fine


def _annulla_filtro(d):
    """Inno riscrive gli indirizzi delle istruzioni CALL/JMP per comprimere meglio: qui si ripristinano."""
    d = bytearray(d)
    i, n = 0, len(d)
    while i <= n - 5:
        if d[i] in (0xE8, 0xE9) and (i & 0xFFFF) <= 0xFFFB:
            if d[i + 4] in (0, 255):
                r = (int.from_bytes(d[i + 1:i + 4], "little") - (i + 5)) & 0xFFFFFF
                if r & 0x800000:
                    d[i + 4] ^= 0xFF
                d[i + 1:i + 4] = r.to_bytes(3, "little")
            i += 5
        else:
            i += 1
    return bytes(d)


def _nomi_inno(testa, quanti):
    """Associa i nomi di destinazione ai file, leggendo le voci [Files] dell'installer."""
    nomi = {}
    for m in re.finditer(rb"\{\0", testa):
        try:
            o = m.start() - 4
            n = struct.unpack_from("<I", testa, o)[0]
            if o < 0 or not 8 <= n <= 1024 or n % 2:
                continue
            nome = testa[o + 4:o + 4 + n].decode("utf-16le")
            if not nome.isprintable() or "." not in nome.rsplit("\\", 1)[-1]:
                continue
            o += 4 + n
            for _ in range(8):  # altre otto stringhe della voce, quasi sempre vuote
                k = struct.unpack_from("<I", testa, o)[0]
                if k > 4096:
                    raise ValueError
                o += 4 + k
            pos = struct.unpack_from("<I", testa, o + 20)[0]  # dopo due versioni minime di Windows
            if pos < quanti:
                nomi.setdefault(pos, nome)
        except (struct.error, ValueError):
            continue
    return nomi


def apri_inno(b):
    """Ritorna (versione, [(nome, dati)], avvisi). Versione None se non è un installer Inno."""
    segni = list(re.finditer(rb"Inno Setup Setup Data \(([\d.]+)", b))
    if not segni:
        return None, [], []
    versione = segni[-1][1].decode()
    errori = (ValueError, struct.error, lzma.LZMAError, IndexError)
    try:
        testa, o = _blocco(b, segni[-1].start() + 64)
    except errori:
        return versione, [], [f"Installer Inno Setup {versione}: formato non supportato, il contenuto non è stato aperto."]
    out, avvisi = [("[comandi dell'installer]", testa)], []
    if b"{\0s\0r\0c\0}\0" in testa or b"{src}" in testa:
        avvisi.append("L'installer usa file esterni (di solito i .bin nella stessa cartella): il loro contenuto NON è stato controllato.")
    try:
        elenco, _ = _blocco(b, o)
        forma, impronta = ("<IIIqqq20sqIIH", hashlib.sha1) if len(elenco) % 74 == 0 else ("<IIIqqq32sqIIH", hashlib.sha256)
        passo = struct.calcsize(forma)
        if len(elenco) % passo:
            raise ValueError
        rec = [struct.unpack_from(forma, elenco, i) for i in range(0, len(elenco), passo)]
    except errori:
        return versione, out, avvisi + [f"Inno Setup {versione}: ho letto i comandi ma non i file interni."]
    nomi = _nomi_inno(testa, len(rec))
    base = b.find(b"zlb\x1a", pe.dimensione(b, 0) if pe.intestazione(b) else 0)
    gruppi, totale, esterni, rotti = {}, 0, 0, 0
    for i, r in enumerate(rec[:MAX_VOCI]):
        parte, off, sub, dim, compr, atteso = r[0], r[2], r[3], r[4], r[5], r[6]
        if parte or base < 0 or b[base + off:base + off + 4] != b"zlb\x1a":
            esterni += 1
            continue
        if off not in gruppi:
            q, gruppi[off] = b[base + off + 4:base + off + 4 + compr], b""
            for prova in (_lzma2, _lzma1, _zlib, bytes):
                if totale >= MAX_TOTALE:
                    break
                try:
                    gruppi[off] = prova(q)
                    break
                except (lzma.LZMAError, zlib.error, ValueError, IndexError):
                    continue
            totale += len(gruppi[off])
        d = gruppi[off][sub:sub + dim]
        if impronta(d).digest() != atteso:
            d = _annulla_filtro(d)
            if impronta(d).digest() != atteso:
                rotti += 1
                continue
        out.append((nomi.get(i, f"file interno {i + 1}"), d))
    if len(rec) > MAX_VOCI:
        avvisi.append(f"L'installer ha {len(rec)} file: ne ho aperti solo {MAX_VOCI}.")
    if esterni:
        avvisi.append(f"{esterni} file dell'installer stanno in file separati e non sono stati controllati.")
    if rotti:
        avvisi.append(f"{rotti} file dell'installer non sono stati ricostruiti (cifrati o formato non supportato).")
    return versione, out, avvisi


def pe_nascosti(b, massimo=20):
    """Programmi interi incorporati in chiaro dentro un altro file."""
    out, i = [], b.find(b"MZ", 1)
    while i >= 0 and len(out) < massimo:
        salto = 2
        if pe.intestazione(b, i) is not None:
            n = pe.dimensione(b, i)
            if n >= 1024:
                out.append((f"programma incorporato ({i:#x})", b[i:i + n]))
                salto = n
        i = b.find(b"MZ", i + salto)
    return out
