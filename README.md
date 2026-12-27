# Analizza EXE

App locale che controlla programmi, installer e archivi **senza eseguirli** e spiega in italiano che cosa contengono.

## Avvio

Doppio clic su `Avvia.bat`: si apre il browser su `http://127.0.0.1:8765/`. Per chiudere, chiudi la finestra nera.

Servono Windows, Python 3.10 o successivo e, per archivi e installer NSIS, [7-Zip](https://www.7-zip.org/). Nessun'altra installazione.

Dalla riga di comando: `python prova.py "C:\percorso\file.exe"`

## Che cosa controlla

- **Antivirus:** Microsoft Defender sul file intero e, uno per uno, sui file interni.
- **Impronte:** confronto con i malware elencati in `dati/hash_noti.json` (puoi aggiungerne).
- **Firma digitale:** chi ha firmato il file e se è stato modificato.
- **Contenuto:** apre zip, 7z, rar, msi, NSIS, Inno Setup e i programmi incorporati in altri file.
- **Testo nascosto:** decifra Base64 e XOR a un byte.
- **Comportamenti:** antivirus manomesso, furto di password, ransomware, miner, avvio automatico, firewall, file hosts, comandi nascosti e altro. Le regole sono in `motore/regole.py`.

## Come leggere il risultato

| Esito | Significato |
|---|---|
| Malware | Riconosciuto dall'antivirus o identico a un malware noto |
| Molto sospetto | Più comportamenti tipici dei malware |
| Da verificare | Caratteristiche usate anche da programmi normali |
| Nessun segnale | Non ha trovato nulla. **Non vuol dire sicuro** |

## Limiti

- Un malware nuovo, cifrato bene o che scarica il resto da internet può sfuggire.
- I file esterni usati da un installer, come i `.bin` dei repack, non vengono aperti.
- Le versioni recenti di Inno Setup potrebbero non aprirsi: in quel caso il rapporto lo dice.
- Dei file oltre 400 MB esamina in dettaglio solo i primi 400 MB.

## Privacy e sicurezza

- Risponde solo a questo PC e non carica il file da nessuna parte. Il pulsante VirusTotal apre il sito passando solo l'impronta, e solo se lo premi. Defender segue le impostazioni di Windows, compreso l'eventuale invio di campioni a Microsoft.
- I file trascinati vengono copiati in una cartella temporanea e cancellati a fine analisi. Anche il contenuto di alcuni installer passa da lì per pochi secondi.
- Non aggiungere esclusioni a Defender: se blocca un file, l'app lo segnala.

## Test

`python -m unittest discover test`
