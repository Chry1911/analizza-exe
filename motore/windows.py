"""Controlli affidati a Windows: Defender, AMSI e firma digitale."""
import ctypes
import json
import os
import re
import subprocess

from .contenuto import SENZA_FINESTRA


def defender(percorso):
    """Scansione con Defender senza rimuovere nulla. stato: pulito | minaccia | non_disponibile."""
    exe = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe")
    niente = {"stato": "non_disponibile", "nomi": []}
    if not os.path.isfile(exe):
        return niente
    try:
        r = subprocess.run([exe, "-Scan", "-ScanType", "3", "-File", percorso, "-DisableRemediation"],
                           capture_output=True, timeout=240, creationflags=SENZA_FINESTRA)
    except (subprocess.TimeoutExpired, OSError):
        return niente
    testo = r.stdout.decode("utf-8", "replace")
    nomi = sorted({x.strip() for x in re.findall(r"^\s*Threat\s*:\s*(.+)$", testo, re.M)})
    if nomi:
        return {"stato": "minaccia", "nomi": nomi}
    if r.returncode == 0:
        return {"stato": "pulito", "nomi": []}
    # Codice 2 = minaccia trovata OPPURE scansione fallita: senza un nome non si può affermare nulla.
    return niente


def firma(percorso):
    """Il percorso passa da una variabile d'ambiente: così non può diventare un comando."""
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              "$s=Get-AuthenticodeSignature -LiteralPath $env:ANALISI_FILE;"
              "@{stato=[string]$s.Status;chi=[string]$s.SignerCertificate.Subject}|ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                           capture_output=True, timeout=60, env={**os.environ, "ANALISI_FILE": percorso},
                           creationflags=SENZA_FINESTRA)
        d = json.loads(r.stdout.decode("utf-8-sig", "replace"))
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return {"stato": "sconosciuta", "chi": ""}
    m = re.search(r'CN=("[^"]+"|[^,]+)', d["chi"])
    # UnknownError è la risposta di Windows per i file che non possono contenere una firma.
    stato = {"Valid": "valida", "NotSigned": "assente", "UnknownError": "assente", "HashMismatch": "manomessa"}
    return {"stato": stato.get(d["stato"], "sconosciuta"), "chi": m[1].strip('"') if m else ""}


class Amsi:
    """Fa esaminare all'antivirus installato dei dati in memoria, senza scriverli su disco."""

    def __init__(self):
        self.ok = False
        try:
            self.dll = ctypes.WinDLL("amsi")
            self.ctx = ctypes.c_void_p()
            self.dll.AmsiInitialize.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)]
            self.dll.AmsiScanBuffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_wchar_p,
                                                ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            self.dll.AmsiUninitialize.argtypes = [ctypes.c_void_p]
            self.ok = self.dll.AmsiInitialize("AnalizzaExe", ctypes.byref(self.ctx)) == 0
        except (OSError, AttributeError):
            pass

    def malevolo(self, dati, nome):
        """True, False, oppure None se il controllo non è riuscito."""
        if not self.ok or not dati:
            return None
        esito = ctypes.c_int()
        if self.dll.AmsiScanBuffer(self.ctx, dati, len(dati), nome[:200], None, ctypes.byref(esito)) != 0:
            return None
        return esito.value >= 32768

    def chiudi(self):
        if self.ok:
            self.dll.AmsiUninitialize(self.ctx)
            self.ok = False
