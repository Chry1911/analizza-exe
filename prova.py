"""Analisi da riga di comando: python prova.py file1 [file2 ...]"""
import sys
import time

from motore import Analisi

for p in sys.argv[1:]:
    t = time.time()
    try:
        r = Analisi(p, p.replace("\\", "/").split("/")[-1]).esegui()
    except OSError as e:
        print(p, "ERRORE", e)
        continue
    print(f"{r['nome']}: {r['esito']} ({r['punti']} punti) defender={r['defender']['stato']} firma={r['firma']['stato']} "
          f"{r['firma']['chi']} pezzi={len(r['contenuto'])} antivirus-interni={r['interni_antivirus']} {time.time() - t:.0f}s")
    for s in r["segnalazioni"]:
        print("   ", s["gravita"], s["id"], "|", s["prove"][0]["dove"][-50:], "|", s["prove"][0]["testo"][:110])
    for a in r["limiti"]:
        print("    limite:", a)
