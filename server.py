"""Analizza EXE: app locale. Avvio: python server.py [--porta 8765] [--no-browser]

Risponde solo a questo PC (127.0.0.1) e non invia nulla in rete.
"""
import argparse
import json
import os
import secrets
import shutil
import tempfile
import threading
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from motore import Analisi

QUI = os.path.dirname(os.path.abspath(__file__))
STATICI = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/stile.css": ("stile.css", "text/css")}
TOKEN = secrets.token_urlsafe(24)   # impedisce ad altri siti aperti nel browser di usare l'app
MAX_CARICO = 4 << 30
MAX_LAVORI = 30
lavori = {}
lucchetto = threading.Lock()
una_alla_volta = threading.Semaphore(1)


def analizza(id_, percorso, nome, password, cartella):
    lavoro = lavori[id_]
    try:
        with una_alla_volta:
            rapporto = Analisi(percorso, nome, password, lambda t: lavoro.update(fase=t)).esegui()
        lavoro.update(stato="finito", rapporto=rapporto)
    except Exception as e:
        traceback.print_exc()
        lavoro.update(stato="errore", errore=f"{type(e).__name__}: {e}")
    finally:
        if cartella:
            shutil.rmtree(cartella, ignore_errors=True)


def avvia(percorso, nome, password, cartella=None):
    id_ = secrets.token_hex(8)
    with lucchetto:
        while len(lavori) >= MAX_LAVORI:
            lavori.pop(next(iter(lavori)))
        lavori[id_] = {"stato": "in corso", "fase": "In attesa"}
    threading.Thread(target=analizza, args=(id_, percorso, nome, password, cartella), daemon=True).start()
    return id_


class Gestore(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def rispondi(self, codice, corpo, tipo="application/json"):
        if not isinstance(corpo, bytes):
            corpo = json.dumps(corpo, ensure_ascii=False).encode()
        self.send_response(codice)
        self.send_header("Content-Type", tipo + "; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
        self.end_headers()
        self.wfile.write(corpo)

    def permesso(self, api):
        porta = self.server.server_address[1]
        ok = self.headers.get("Host") in (f"127.0.0.1:{porta}", f"localhost:{porta}")
        if ok and api:
            ok = secrets.compare_digest(self.headers.get("X-Token", ""), TOKEN)
        if not ok:
            self.close_connection = True
            self.rispondi(403, {"errore": "Accesso rifiutato. Ricarica la pagina."})
        return ok

    def do_GET(self):
        via = urllib.parse.urlsplit(self.path).path
        if not self.permesso(via.startswith("/api/")):
            return
        if via in STATICI:
            nome, tipo = STATICI[via]
            with open(os.path.join(QUI, "web", nome), "rb") as f:
                self.rispondi(200, f.read().replace(b"%%TOKEN%%", TOKEN.encode()), tipo)
        elif via.startswith("/api/lavoro/") and via[12:] in lavori:
            self.rispondi(200, lavori[via[12:]])
        else:
            self.rispondi(404, {"errore": "Non trovato"})

    def do_POST(self):
        if not self.permesso(True):
            return
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            n = -1
        if not 0 < n <= MAX_CARICO:
            self.close_connection = True
            self.rispondi(413, {"errore": "File vuoto o più grande di 4 GB. Per i file grandi usa il percorso."})
            return
        password = urllib.parse.unquote(self.headers.get("X-Password", ""))
        if self.path == "/api/percorso":
            if n > 65536:
                self.close_connection = True
                return self.rispondi(413, {"errore": "Richiesta troppo grande"})
            try:
                p = json.loads(self.rfile.read(n))["percorso"].strip().strip('"')
            except (ValueError, KeyError, AttributeError, TypeError):
                return self.rispondi(400, {"errore": "Percorso non valido"})
            if not os.path.isfile(p):
                return self.rispondi(400, {"errore": "Non trovo questo file. Controlla il percorso."})
            return self.rispondi(200, {"id": avvia(os.path.abspath(p), os.path.basename(p), password)})
        if self.path == "/api/carica":
            nome = os.path.basename(urllib.parse.unquote(self.headers.get("X-Nome", "")).replace("\\", "/")) or "file"
            cartella = tempfile.mkdtemp(prefix="analisi_")
            # Estensione neutra: un doppio clic per sbaglio non può avviare il file.
            p = os.path.join(cartella, "file.campione")
            try:
                with open(p, "wb") as f:
                    while n:
                        x = self.rfile.read(min(n, 1 << 20))
                        if not x:
                            raise ConnectionError("caricamento interrotto")
                        f.write(x)
                        n -= len(x)
            except OSError as e:
                shutil.rmtree(cartella, ignore_errors=True)
                self.close_connection = True
                return self.rispondi(500, {"errore": f"Non riesco a salvare la copia temporanea: {e}"})
            return self.rispondi(200, {"id": avvia(p, nome, password, cartella)})
        self.close_connection = True
        self.rispondi(404, {"errore": "Non trovato"})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False   # su Windows, True permetterebbe a due copie di usare la stessa porta


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--porta", type=int, default=8765)
    a.add_argument("--no-browser", action="store_true")
    o = a.parse_args()
    try:
        s = Server(("127.0.0.1", o.porta), Gestore)
    except OSError:
        raise SystemExit(f"La porta {o.porta} è occupata: l'app è già aperta? Altrimenti prova --porta 8766")
    url = f"http://127.0.0.1:{o.porta}/"
    print(f"Analizza EXE è pronto su {url}\nPer chiuderlo: Ctrl+C o chiudi questa finestra.", flush=True)
    if not o.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
