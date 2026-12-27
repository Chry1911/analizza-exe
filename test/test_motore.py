"""Test con campioni finti e innocui, tutti in memoria: python -m unittest discover test"""
import base64
import io
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from motore import contenuto, decodifica, pe, windows  # noqa: E402
from motore.analisi import Analisi  # noqa: E402

PULITO = {"stato": "pulito", "nomi": []}
SENZA_FIRMA = {"stato": "assente", "chi": ""}
with open(contenuto.trova_7zip() or sys.executable, "rb") as f:
    PROGRAMMA = f.read()


def analizza(dati, nome="campione.exe", password="", difesa=PULITO, firma=SENZA_FIRMA):
    fd, p = tempfile.mkstemp(suffix=".campione")
    with os.fdopen(fd, "wb") as f:
        f.write(dati)
    try:
        with mock.patch.object(windows, "defender", return_value=difesa), \
                mock.patch.object(windows, "firma", return_value=firma), \
                mock.patch.object(windows.Amsi, "malevolo", return_value=False):
            return Analisi(p, nome, password).esegui()
    finally:
        os.remove(p)


def archivio(**file):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for nome, dati in file.items():
            z.writestr(nome.replace("__", "."), dati)
    return b.getvalue()


def ids(r):
    return {s["id"] for s in r["segnalazioni"]}


class Verdetti(unittest.TestCase):
    def test_programma_normale(self):
        r = analizza(PROGRAMMA)
        self.assertEqual(r["esito"], "nessun_segnale")
        self.assertTrue(r["programma"]["importazioni"])

    def test_minaccia_di_defender_decide(self):
        r = analizza(PROGRAMMA, difesa={"stato": "minaccia", "nomi": ["Trojan:Finto"]}, firma={"stato": "valida", "chi": "X"})
        self.assertEqual(r["esito"], "malware")

    def test_defender_non_riuscito_viene_detto(self):
        r = analizza(PROGRAMMA, difesa={"stato": "non_disponibile", "nomi": []})
        self.assertTrue(any("Defender" in t for t in r["limiti"]))

    def test_server_noto(self):
        self.assertEqual(analizza(b"collegati a 45.137.42.98:8443 ora")["esito"], "malware")

    def test_versione_non_e_un_indirizzo(self):
        self.assertNotIn("ip-diretto", ids(analizza(b"versione 6.0.1.2 e 10.0.0.1:8080")))
        self.assertIn("ip-diretto", ids(analizza(b"http://93.184.215.14/x")))

    def test_una_parola_sola_non_basta(self):
        self.assertNotIn("stealer", ids(analizza(b"Login Data")))
        self.assertIn("stealer", ids(analizza(b"\\Login Data\nwallet.dat\ncookies.sqlite")))

    def test_utf16(self):
        self.assertIn("firewall", ids(analizza("netsh advfirewall firewall add rule".encode("utf-16le"))))


class Nascosti(unittest.TestCase):
    COMANDO = b"New-NetFirewallRule -DisplayName prova -Direction Inbound # testo abbastanza lungo per il controllo"

    def test_base64(self):
        r = analizza(b"x = '" + base64.b64encode(self.COMANDO) + b"'")
        self.assertIn("firewall", ids(r))
        self.assertIn("DisplayName", r["decodificati"][0]["testo"])

    def test_base64_utf16(self):
        testo = self.COMANDO.decode().encode("utf-16le")
        self.assertIn("firewall", ids(analizza(b"cmd " + base64.b64encode(testo))))

    def test_base64_e_xor(self):
        r = analizza(b"x = '" + base64.b64encode(decodifica.xor(self.COMANDO, 44)) + b"'")
        self.assertLessEqual({"firewall", "testo-nascosto"}, ids(r))

    def test_programma_xor(self):
        r = analizza(b"dati" * 50 + decodifica.xor(PROGRAMMA[:300000], 91))
        self.assertIn("programma-nascosto", ids(r))

    def test_programma_incorporato_in_chiaro(self):
        r = analizza(PROGRAMMA + b"\0" * 64 + PROGRAMMA[:-7] + b"diverso")
        self.assertTrue(any("incorporato" in c["nome"] for c in r["contenuto"]))


@unittest.skipUnless(contenuto.trova_7zip(), "serve 7-Zip")
class Archivi(unittest.TestCase):
    def test_archivio_annidato(self):
        r = analizza(archivio(dentro__zip=archivio(leggi__txt=b"45.137.42.98", vuoto__txt=b"")), "a.zip")
        self.assertEqual(r["esito"], "malware")
        self.assertTrue(any("dentro.zip › leggi.txt" == c["nome"] for c in r["contenuto"]))

    def test_doppia_estensione(self):
        self.assertIn("doppia-estensione", ids(analizza(archivio(**{"foto.jpg.exe": PROGRAMMA}), "a.zip")))

    def test_archivio_rotto(self):
        r = analizza(archivio(a__txt=b"ciao" * 100)[:60], "a.zip")
        self.assertTrue(r["limiti"])

    def test_password(self):
        with tempfile.TemporaryDirectory() as d:
            f, z = os.path.join(d, "a.txt"), os.path.join(d, "a.7z")
            with open(f, "wb") as x:
                x.write(b"server 45.137.42.98")
            contenuto._esegui([contenuto.trova_7zip(), "a", "-psegreta", "-mhe=on", z, f], 1 << 20)
            with open(z, "rb") as x:
                dati = x.read()
        self.assertTrue(any("password" in t for t in analizza(dati, "a.7z")["limiti"]))
        self.assertEqual(analizza(dati, "a.7z", "segreta")["esito"], "malware")

    def test_limite_di_estrazione(self):
        with mock.patch.object(contenuto, "MAX_TOTALE", 1000), mock.patch.object(contenuto, "MAX_FILE", 1000):
            r = analizza(archivio(zeri__bin=b"\0" * 5_000_000), "bomba.zip")
        self.assertTrue(all((c["dimensione"] or 0) <= 6000 for c in r["contenuto"]))
        self.assertTrue(r["limiti"])


class Robustezza(unittest.TestCase):
    def test_file_troncati_o_casuali(self):
        for n in (0, 1, 2, 63, 64, 100, 300, 1000, 5000):
            pe.analizza(PROGRAMMA[:n])
            contenuto.pe_nascosti(b"x" + PROGRAMMA[:n])
        guasto = bytearray(PROGRAMMA[:4096])
        for i in range(0, 4096, 7):
            guasto[i] ^= 0xA5
            pe.analizza(bytes(guasto))
        contenuto.apri_inno(PROGRAMMA[:5000] + b"Inno Setup Setup Data (6.9.9) (u)" + os.urandom(3000))


if __name__ == "__main__":
    unittest.main()
