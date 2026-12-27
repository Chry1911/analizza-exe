"""Coordina i controlli e costruisce il rapporto. Il file non viene mai eseguito."""
import hashlib
import ipaddress
import json
import os
import re
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from . import contenuto, decodifica, pe, regole, windows

MAX_LETTURA = 400 << 20
MAX_LIVELLI = 4
MAX_PEZZI = 1500
SCRIPT = (".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk")
FINTE = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|mp[34]|txt|zip)\s*\.(exe|scr|com|bat|cmd|js|vbs|lnk)$", re.I)
DI_WINDOWS = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "explorer.exe", "taskhostw.exe",
              "runtimebroker.exe", "dllhost.exe", "conhost.exe", "smss.exe"}
HASH_NOTI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dati", "hash_noti.json")
FIRME_FILE = ((b"PK\x03\x04", "archivio"), (b"7z\xbc\xaf", "archivio"), (b"Rar!", "archivio"), (b"MSCF", "archivio"),
              (b"\xd0\xcf\x11\xe0", "documento o MSI"), (b"\x7fELF", "programma Linux"), (b"%PDF", "PDF"),
              (b"\x89PNG", "immagine"), (b"\xff\xd8\xff", "immagine"))


def testo_di(b):
    """Tutto il testo leggibile (ASCII e UTF-16), una stringa per riga."""
    a = re.findall(rb"[\x20-\x7e]{5,}", b)
    u = [x[::2] for x in re.findall(rb"(?:[\x20-\x7e]\0){5,}", b)]
    return b"\n".join(a + u)


def tipo_di(nome, b):
    if pe.intestazione(b) is not None:
        return "programma"
    for firma, t in FIRME_FILE:
        if b.startswith(firma):
            return t
    return "script" if nome.lower().endswith(SCRIPT) else "altro"


def host_di(url):
    return re.sub(r"^https?://|[:/].*$", "", url).lower()


class Analisi:
    def __init__(self, percorso, nome, password="", avanzamento=lambda t: None):
        self.percorso, self.nome, self.password, self.avanza = percorso, nome, password, avanzamento
        self.trovati, self.pezzi, self.avvisi = {}, [], []
        self.url, self.decodificati, self.info = Counter(), [], set()
        self.visti, self.amsi_ok, self.amsi_no = set(), 0, 0
        self.dati_pe, self.budget_xor = None, 32 << 20
        try:
            with open(HASH_NOTI, encoding="utf-8") as f:
                self.noti = {k.lower(): v for k, v in json.load(f).items()}
        except (OSError, ValueError):
            self.noti = {}
            self.avviso("L'elenco dati/hash_noti.json non è leggibile.")

    def segnala(self, id_, gravita, tipo, titolo, spiegazione, dove, prova="", certo=False):
        t = self.trovati.setdefault(id_, {"id": id_, "gravita": gravita, "tipo": tipo, "titolo": titolo,
                                          "spiegazione": spiegazione, "certo": certo, "prove": []})
        p = {"dove": dove, "testo": prova[:300]}
        if len(t["prove"]) < 12 and p not in t["prove"]:
            t["prove"].append(p)

    def avviso(self, t):
        if t not in self.avvisi:
            self.avvisi.append(t)

    def hash_noto(self, nome, sha):
        if sha in self.noti:
            self.segnala("hash-noto", "critica", "Malware già conosciuto", "È un malware già conosciuto",
                         "L'impronta del file coincide con una già analizzata.", nome, self.noti[sha], True)

    # ---- un singolo pezzo: il file, oppure un file al suo interno ----
    def pezzo(self, nome, b, livello, percorso=None):
        sha = hashlib.sha256(b).hexdigest()
        if sha in self.visti:
            return
        if len(self.pezzi) >= MAX_PEZZI:
            self.avviso(f"Troppi file interni: mi sono fermato a {MAX_PEZZI}.")
            return
        self.visti.add(sha)
        base = re.split(r"[\\/]", nome.split(" › ")[-1])[-1]
        self.avanza(f"Esamino {base[-60:]}")
        tipo = tipo_di(base, b)
        voce = {"nome": nome, "livello": livello, "dimensione": len(b), "sha256": sha, "tipo": tipo, "sospetto": False}
        self.pezzi.append(voce)

        self.hash_noto(nome, sha)
        if livello and (tipo in ("programma", "script") or len(b) < 1 << 20):
            esito = self.amsi.malevolo(b, base) if len(b) <= 64 << 20 else None
            if esito:
                self.segnala("amsi", "critica", "Riconosciuto dall'antivirus", "L'antivirus riconosce un file interno",
                             "Il file nascosto all'interno è già noto all'antivirus di Windows.", nome, "", True)
            self.amsi_ok += esito is not None
            self.amsi_no += esito is None
        if FINTE.search(base):
            self.segnala("doppia-estensione", "alta", "Si finge un altro file", "Finge di essere un documento o un'immagine",
                         "Il nome ha una doppia estensione per far sembrare innocuo un programma.", nome, base)
        if base.lower() in DI_WINDOWS and livello:
            self.segnala("nome-windows", "alta", "Si finge un altro file", "Usa il nome di un componente di Windows",
                         "Un pacchetto normale non contiene file con questi nomi.", nome, base)

        testo = testo_di(b)
        if tipo == "programma":
            self.programma(nome, b, livello)
        self.regole(nome, testo)
        self.rete(nome, testo)
        self.nascosti(nome, b, testo, livello, tipo)
        voce["sospetto"] = any(p["dove"].startswith(nome) for t in self.trovati.values()
                               if t["gravita"] != "bassa" for p in t["prove"])
        self.apri(nome, b, livello, tipo, percorso)

    def programma(self, nome, b, livello):
        d = pe.analizza(b)
        if livello == 0:
            self.dati_pe = d
        nomi = {s["nome"].lower() for s in d["sezioni"]}
        for cerca, chi, grav in (("upx", "UPX", "bassa"), (".vmp", "VMProtect", "media"), (".themida", "Themida", "media"),
                                 (".enigma", "Enigma", "media"), (".aspack", "ASPack", "media")):
            if any(n.startswith(cerca) for n in nomi):
                self.segnala("protetto-" + chi, grav, "Codice nascosto", f"Il codice è compresso o protetto ({chi})",
                             "Il vero programma compare solo quando viene eseguito, quindi questa analisi ne vede poco.", nome, chi)
        piene = [s for s in d["sezioni"] if s["entropia"] > 7.6 and s["dimensione"] > 50000 and s["nome"].lower() != ".rsrc"]
        if piene and sum(map(len, d["importazioni"].values())) < 15 and not any(n.startswith("upx") for n in nomi):
            self.segnala("cifrato", "media", "Codice nascosto", "Il codice sembra cifrato",
                         "Quasi tutto il programma è illeggibile e dichiara pochissime funzioni.", nome,
                         ", ".join(f"{s['nome']} (casualità {s['entropia']} su 8)" for s in piene))

    def regole(self, nome, testo):
        basso = testo.lower()
        for r in regole.REGOLE:
            m = [x for x in (q.search(basso) for q in r.modelli) if x]
            if len(m) < r.minimo:
                continue
            for x in m[:6]:
                da = max(testo.rfind(b"\n", 0, x.start()) + 1, x.start() - 80)
                a = testo.find(b"\n", x.end())
                a = min(a if a >= 0 else len(testo), x.end() + 160)
                self.segnala(r.id, r.gravita, r.tipo, r.titolo, r.spiegazione, nome, testo[da:a].decode("latin1"))
        for m, cosa in regole.INFORMAZIONI:
            if nome == self.nome and re.search(m, basso):
                self.info.add(cosa)

    def rete(self, nome, testo):
        for m in re.finditer(rb"https?://[A-Za-z0-9.\-]*[A-Za-z0-9](?::\d+)?(?:/[\w.\-/%?=&+~#]*)?", testo):
            u = m.group().decode("latin1")[:250]
            if len(self.url) < 3000 and "." in host_di(u):
                self.url[u] += 1
        for m in re.finditer(rb"(?<![\w.])(https?://)?(\d{1,3}(?:\.\d{1,3}){3})(:\d{2,5})?(?![\w.])", testo):
            ip = m[2].decode()
            try:
                pubblico = ipaddress.ip_address(ip).is_global
            except ValueError:
                continue
            if ip in regole.SERVER_NOTI:
                self.segnala("server-noto", "critica", "Malware già conosciuto", "Contatta un server malevolo già visto",
                             "L'indirizzo appartiene a un malware analizzato in precedenza.", nome,
                             f"{ip}: {regole.SERVER_NOTI[ip]}", True)
            # Un numero nudo tipo 6.0.1.2 è quasi sempre una versione: servono http:// o una porta.
            elif pubblico and (m[1] or m[3]):
                self.segnala("ip-diretto", "media", "Contatta server anonimi", "Contatta un server tramite indirizzo numerico",
                             "I servizi seri usano di solito un nome di dominio, non un indirizzo nudo.", nome, m.group().decode())

    def nascosti(self, nome, b, testo, livello, tipo):
        if livello >= MAX_LIVELLI:
            return
        trovati = decodifica.base64_nascosto(testo)
        if tipo in ("programma", "script", "altro") and len(b) <= min(self.budget_xor, decodifica.MAX_XOR):
            self.budget_xor -= len(b)
            trovati += decodifica.xor_nascosto(b)
        for come, d in trovati:
            dentro = f"{nome} › {come}"
            if come.startswith("programma"):
                self.segnala("programma-nascosto", "alta", "Codice nascosto", "Contiene un programma nascosto",
                             "Un eseguibile è stato codificato per non farsi notare.", nome, f"{come}, {len(d)} byte")
                self.pezzo(dentro, d, livello + 1)
                continue
            if len(self.decodificati) < 60:
                self.decodificati.append({"dove": nome, "come": come, "testo": d[:3000].decode("utf-8", "replace")})
            if "XOR" in come:
                self.segnala("testo-nascosto", "media", "Codice nascosto", "Nasconde del testo cifrandolo",
                             "Il testo decifrato è riportato più sotto.", nome, d[:200].decode("latin1"))
            self.regole(dentro, d)
            self.rete(dentro, d)

    def apri(self, nome, b, livello, tipo, percorso):
        if livello >= MAX_LIVELLI:
            if tipo == "archivio":
                self.avviso(f"Archivi annidati: non ho aperto oltre {MAX_LIVELLI} livelli.")
            return
        interni, inno = [], None
        if tipo == "programma":
            inno, interni, avv = contenuto.apri_inno(b)
            for a in avv:
                self.avviso(a)
        if not inno:
            t, avv = None, []
            if percorso:
                t, interni, avv = contenuto.apri_7zip(percorso, self.password)
            elif tipo in ("archivio", "documento o MSI") or b"NullsoftInst" in b:
                t, interni, avv = self.annidato(b)
            for a in avv:
                self.avviso(a)
            if t:
                self.info.add(f"Contenitore di tipo {t}")
            elif tipo == "programma":
                interni = contenuto.pe_nascosti(b)
        for n, d in interni:
            intero = f"{nome} › {n}" if livello else n
            if d is None:
                self.pezzi.append({"nome": intero, "livello": livello + 1, "dimensione": None, "sha256": "",
                                   "tipo": "non aperto", "sospetto": False})
            elif d:
                self.pezzo(intero, d, livello + 1)

    def annidato(self, b):
        """7-Zip vuole un file: copia temporanea con estensione neutra, cancellata subito dopo."""
        fd, p = tempfile.mkstemp(suffix=".campione", prefix="analisi_")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(b)
            return contenuto.apri_7zip(p, self.password)
        except OSError:
            return None, [], ["Un archivio interno non è stato aperto: probabilmente l'antivirus l'ha bloccato."]
        finally:
            try:
                os.remove(p)
            except OSError:
                pass

    # ---- rapporto ----
    def leggi(self):
        sha, md5, dim, parti = hashlib.sha256(), hashlib.md5(), 0, []
        with open(self.percorso, "rb") as f:
            while x := f.read(1 << 22):
                sha.update(x)
                md5.update(x)
                if dim < MAX_LETTURA:
                    parti.append(x)
                dim += len(x)
        if dim > MAX_LETTURA:
            self.avviso(f"File molto grande: ho esaminato in dettaglio solo i primi {MAX_LETTURA >> 20} MB.")
        return b"".join(parti), sha.hexdigest(), md5.hexdigest(), dim

    def esegui(self):
        sha = md5 = ""
        dim = 0
        with ThreadPoolExecutor(2) as gruppo:
            difesa = gruppo.submit(windows.defender, self.percorso)
            firma = gruppo.submit(windows.firma, self.percorso)
            self.amsi = windows.Amsi()
            try:
                b, sha, md5, dim = self.leggi()
                self.hash_noto(self.nome, sha)
                self.pezzo(self.nome, b, 0, self.percorso)
            except OSError as e:
                # 225 e 226: Windows rifiuta l'accesso perché il file contiene un virus.
                if getattr(e, "winerror", None) not in (225, 226) and os.path.exists(self.percorso):
                    raise
                self.segnala("bloccato", "critica", "Riconosciuto dall'antivirus", "L'antivirus ha bloccato il file",
                             "Windows ha impedito perfino di leggerlo.", self.nome, "", True)
                self.avviso("Il contenuto non è stato esaminato del tutto perché l'antivirus ha bloccato il file.")
            finally:
                self.amsi.chiudi()
            self.avanza("Aspetto l'esito di Microsoft Defender")
            difesa, firma = difesa.result(), firma.result()
        if difesa["stato"] == "minaccia":
            self.segnala("defender", "critica", "Riconosciuto dall'antivirus", "Microsoft Defender lo riconosce come minaccia",
                         "Il nome indica la famiglia assegnata da Microsoft.", self.nome, ", ".join(difesa["nomi"]), True)
        elif difesa["stato"] == "non_disponibile":
            self.avviso("La scansione con Microsoft Defender non è riuscita: manca un controllo importante.")
        if firma["stato"] == "manomessa":
            self.segnala("firma", "alta", "File modificato", "Il file è stato modificato dopo la firma",
                         "La firma digitale non corrisponde più al contenuto.", self.nome, firma["chi"])
        if self.amsi_no:
            self.avviso(f"{self.amsi_no} file interni non sono stati esaminati singolarmente dall'antivirus.")
        return self.rapporto(sha, md5, dim, difesa, firma)

    def rapporto(self, sha, md5, dim, difesa, firma):
        per_host = {}
        for u in self.url:
            per_host.setdefault(host_di(u), []).append(u)
        for h, u in per_host.items():
            if any(h == s or h.endswith("." + s) for s in regole.SERVIZI_ABUSATI):
                self.segnala("servizio-abusato", "bassa", "Scarica altri file", "Usa servizi che possono nascondere la destinazione",
                             "Link accorciati o file condivisi: da soli non provano nulla.", self.nome, u[0])
        elenco = sorted(self.trovati.values(), key=lambda t: -regole.PUNTI[t["gravita"]])
        punti = sum(regole.PUNTI[t["gravita"]] for t in elenco)
        if firma["stato"] == "valida":
            punti //= 2
        if any(t["certo"] for t in elenco):
            esito = "malware"
        elif punti >= 80:
            esito = "molto_sospetto"
        elif punti >= 30:
            esito = "sospetto"
        else:
            esito = "nessun_segnale"
        siti = [{"host": h, "url": u[:8], "comune": any(h == c or h.endswith("." + c) for c in regole.HOST_COMUNI)}
                for h, u in per_host.items()]
        return {
            "nome": self.nome, "dimensione": dim, "sha256": sha, "md5": md5, "esito": esito, "punti": punti,
            "comportamenti": list(dict.fromkeys(t["tipo"] for t in elenco if t["gravita"] != "bassa")),
            "segnalazioni": elenco, "defender": difesa, "firma": firma, "interni_antivirus": self.amsi_ok,
            "informazioni": sorted(self.info), "programma": self.dati_pe, "contenuto": self.pezzi,
            "decodificati": self.decodificati, "limiti": self.avvisi,
            "siti": sorted(siti, key=lambda s: (s["comune"], s["host"]))[:200],
        }
