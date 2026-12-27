"""Regole di riconoscimento.

I modelli si applicano al testo estratto dal file, già in minuscolo.
`minimo` = quanti modelli DIVERSI devono comparire perché la regola scatti:
una sola parola isolata è spesso innocua, la combinazione molto meno.
"""
import re
from dataclasses import dataclass

PUNTI = {"critica": 100, "alta": 40, "media": 15, "bassa": 4}


@dataclass
class Regola:
    id: str
    gravita: str
    tipo: str          # etichetta usata per riassumere che cosa fa
    titolo: str
    spiegazione: str
    modelli: list
    minimo: int = 1

    def __post_init__(self):
        self.modelli = [re.compile(m) for m in self.modelli]


REGOLE = [
    Regola("defender-off", "critica", "Disattiva l'antivirus", "Manomette Microsoft Defender",
           "Aggiunge esclusioni o spegne le protezioni, così altri file malevoli non vengono visti.",
           [rb"add-mppreference[^\n]{0,80}-exclusion", rb"set-mppreference[^\n]{0,80}-disable",
            rb"windows defender\\+exclusions", rb"disableantispyware", rb"disablerealtimemonitoring",
            rb"(sc|net)(\.exe)? (stop|delete|config) windefend"]),
    Regola("ransom", "critica", "Ransomware", "Cancella backup e ripristino di Windows",
           "Elimina le copie di sicurezza o blocca il ripristino: è il passo tipico prima di cifrare i file.",
           [rb"vssadmin[^\n]{0,20} delete shadows", rb"shadowcopy[^\n]{0,10} delete",
            rb"bcdedit[^\n]{0,60}recoveryenabled[^\n]{0,5}no", rb"wbadmin[^\n]{0,10} delete catalog"]),
    Regola("miner", "critica", "Miner di criptovalute", "Usa il PC per minare criptovalute",
           "Contiene indirizzi o nomi di programmi di mining.",
           [rb"stratum\+(tcp|ssl)://", rb"\bxmrig\b", rb"--donate-level"]),
    Regola("uac", "alta", "Scala i privilegi", "Cerca di diventare amministratore di nascosto",
           "Usa trucchi noti per saltare la finestra di conferma di Windows.",
           [rb"ms-settings\\+shell\\+open", rb"mscfile\\+shell\\+open", rb"fodhelper\.exe", rb"computerdefaults\.exe"]),
    Regola("stealer", "alta", "Ruba password e dati", "Cerca password, cookie o portafogli crypto",
           "Nomina più archivi in cui browser, Discord, Telegram o wallet tengono i dati di accesso.",
           [rb"\blogin data\b", rb"\\+local state\b", rb"cookies\.sqlite|\\+network\\+cookies",
            rb"logins\.json|key4\.db", rb"discord[^\n]{0,30}leveldb", rb"telegram desktop\\+tdata", rb"wallet\.dat",
            rb"\\+exodus\\+|\\+electrum\\+|\\+atomic\\+local storage", rb"nkbihfbeogaeaoehlefnkodbefgpgknn",
            rb"loginusers\.vdf"], 3),
    Regola("iniezione", "alta", "Si nasconde in altri processi", "Può inserire codice in altri programmi",
           "Le funzioni presenti insieme permettono di eseguire codice dentro un processo altrui. Le usano anche debugger e anti-cheat.",
           [rb"\bwriteprocessmemory\b", rb"\bvirtualallocex\b", rb"\b(createremotethread(ex)?|ntcreatethreadex|rtlcreateuserthread)\b",
            rb"\b(nt|zw)unmapviewofsection\b", rb"\b(wow64)?setthreadcontext\b", rb"\bqueueuserapc\b"], 3),
    Regola("esfiltrazione", "alta", "Invia dati all'esterno", "Invia dati tramite bot o webhook",
           "Bot di Telegram e webhook di Discord sono spesso usati per spedire dati rubati.",
           [rb"api\.telegram\.org/bot", rb"discord(app)?\.com/api/webhooks/"]),
    Regola("ps-nascosto", "alta", "Esegue comandi nascosti", "Avvia PowerShell in modo nascosto o codificato",
           "Il comando parte senza finestra oppure è scritto in modo da non essere leggibile.",
           [rb"powershell[^\n]{0,120} -(e|en|enc|encodedcommand) +[a-z0-9+/=]{16,}",
            rb"powershell[^\n]{0,120}-w(indowstyle)? +(hidden|1)\b",
            rb"\biex\b[^\n]{0,60}(downloadstring|frombase64string)", rb"(downloadstring|\birm|\biwr)\b[^\n]{0,120}\| *iex\b"]),
    Regola("firewall", "media", "Apre il PC alla rete", "Modifica il firewall di Windows",
           "Crea regole del firewall. È normale per giochi online e server, sospetto altrove.",
           [rb"netsh[^\n]{0,20} advfirewall[^\n]{0,20} (add|set)", rb"new-netfirewallrule"]),
    Regola("scarica", "media", "Scarica altri file", "Può scaricare file da internet",
           "Ciò che scarica non è in questo file, quindi non è stato analizzato.",
           [rb"\burldownloadtofile[aw]?\b", rb"\bdownloadfile\b|\bdownloadstring\b|invoke-webrequest|start-bitstransfer",
            rb"bitsadmin[^\n]{0,20}/transfer", rb"certutil[^\n]{0,30}-urlcache", rb"mshta(\.exe)? +https?:"]),
    Regola("anti-analisi", "media", "Evita i controlli", "Controlla se viene osservato",
           "Cerca macchine virtuali o strumenti di analisi, di solito per comportarsi bene durante i controlli.",
           [rb"\bvbox(service|guest|tray)", rb"\bvmtoolsd|\bvmware(tray|user)", rb"\bsbiedll", rb"\bwireshark\b",
            rb"\bx64dbg|\bollydbg", rb"\bprocmon|process ?hacker", rb"\bfiddler\b", rb"\bqemu-ga\b", rb"\bida64\b"], 3),
    Regola("tastiera", "media", "Registra la tastiera", "Può registrare i tasti premuti",
           "Le funzioni presenti insieme permettono di leggere la tastiera. Le usano anche giochi e scorciatoie.",
           [rb"\bsetwindowshookex[aw]?\b", rb"\bgetasynckeystate\b", rb"\bgetforegroundwindow\b", rb"\bgetkeynametext[aw]?\b"], 4),
    Regola("attivita", "media", "Si avvia da solo", "Crea attività pianificate",
           "Il programma può riavviarsi da solo dopo l'accensione del PC.",
           [rb"schtasks[^\n]{0,30}/create", rb"register-scheduledtask"]),
    Regola("hosts", "media", "Modifica la rete", "Modifica il file hosts di Windows",
           "Può reindirizzare i siti verso altri indirizzi.",
           [rb"drivers\\+etc\\+hosts", rb"\bhosts\.exe add "]),
    Regola("invita-av", "media", "Evita i controlli", "Invita a disattivare l'antivirus",
           "Un programma affidabile non dovrebbe chiederlo.",
           [rb"(disable|turn off)[^\n]{0,25}(antivirus|your av\b|defender)", rb"disattiva[^\n]{0,20}(antivirus|defender)"]),
    Regola("run-key", "bassa", "Si avvia da solo", "Nomina la chiave di avvio automatico",
           "È usata anche da molti programmi normali.", [rb"currentversion\\+run\b"]),
    Regola("ip-pubblico", "bassa", "Raccoglie informazioni", "Chiede l'indirizzo IP pubblico",
           "Serve a identificare il PC o la sua posizione.",
           [rb"api\.ipify\.org", rb"\bip-api\.com", rb"\bipinfo\.io", rb"icanhazip\.com", rb"checkip\.amazonaws"]),
]

INFORMAZIONI = [
    (rb"_meipass|pyinstaller", "Programma Python impacchettato (PyInstaller)"),
    (rb"nullsoft\.nsis|nsis error", "Installer NSIS"),
    (rb"inno setup setup data", "Installer Inno Setup"),
    (rb"app\.asar", "Applicazione Electron"),
    (rb"au3!ea06|autoit v3", "Script AutoIt compilato"),
    (rb"go build id", "Scritto in Go"),
    (rb"/rustc/", "Scritto in Rust"),
    (rb"mscoree\.dll", "Programma .NET"),
]

SERVIZI_ABUSATI = ("pastebin.com", "cdn.discordapp.com", "transfer.sh", "files.catbox.moe", "ngrok.io", "ngrok-free.app",
                   "duckdns.org", "trycloudflare.com", "gofile.io", "bit.ly", "tinyurl.com", "t.me")
HOST_COMUNI = ("microsoft.com", "windows.com", "aka.ms", "w3.org", "digicert.com", "verisign.com", "symantec.com",
               "sectigo.com", "usertrust.com", "comodoca.com", "globalsign.com", "godaddy.com", "entrust.net", "thawte.com",
               "letsencrypt.org", "openssl.org", "python.org", "mozilla.org", "apache.org", "gnu.org", "xmlsoap.org",
               "adobe.com", "purl.org", "symcb.com", "symcd.com")
SERVER_NOTI = {"45.137.42.98": "server usato dal falso «Vodka Continued»"}
