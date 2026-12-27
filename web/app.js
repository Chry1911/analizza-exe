"use strict";
const $ = (id) => document.getElementById(id);
const TOKEN = document.querySelector('meta[name="token"]').content;

const ESITI = {
  malware: ["rosso", "Malware: non aprirlo", "Un controllo certo lo ha riconosciuto. Elimina il file e non eseguirlo."],
  molto_sospetto: ["rosso", "Molto sospetto: non aprirlo", "Contiene più comportamenti tipici dei malware. Senza una spiegazione certa, trattalo come pericoloso."],
  sospetto: ["ambra", "Da verificare prima di aprirlo", "Ha caratteristiche che usano sia i malware sia alcuni programmi normali. Leggi i dettagli."],
  nessun_segnale: ["verde", "Nessun segnale di malware trovato", "Non è una garanzia: un malware nuovo o ben nascosto può sfuggire. Conta anche da dove arriva il file."],
};
const GRADI = { critica: "Gravissimo", alta: "Grave", media: "Da verificare", bassa: "Minore" };

// Tutto ciò che viene dal file analizzato entra come testo, mai come HTML.
function el(tag, props = {}, ...figli) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k in e ? (e[k] = v) : e.setAttribute(k, v);
  e.append(...figli.filter((f) => f !== null && f !== undefined));
  return e;
}
const dimensione = (n) => n === null ? "?" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toLocaleString("it", { maximumFractionDigits: 1 })} MB`;

function stato(testo, errore = false) {
  $("stato").hidden = !testo;
  $("stato").textContent = testo || "";
  $("stato").classList.toggle("errore", errore);
}

async function chiama(via, opzioni = {}) {
  let r;
  try {
    r = await fetch(via, { ...opzioni, headers: { "X-Token": TOKEN, ...opzioni.headers } });
  } catch {
    throw new Error("L'app non risponde. Controlla che la finestra nera sia ancora aperta, poi ricarica la pagina.");
  }
  const d = await r.json();
  if (!r.ok) throw new Error(d.errore || "Errore");
  return d;
}

let corrente = 0;
async function analizza(invio) {
  const mio = ++corrente;
  $("rapporto").hidden = true;
  stato("Preparo il file…");
  try {
    const { id } = await invio();
    for (;;) {
      const l = await chiama(`/api/lavoro/${id}`);
      if (mio !== corrente) return;
      if (l.stato === "errore") throw new Error(`Analisi non riuscita. ${l.errore}`);
      if (l.stato === "finito") { stato(""); mostra(l.rapporto); return; }
      stato(`${l.fase}…`);
      await new Promise((ok) => setTimeout(ok, 400));
    }
  } catch (e) {
    if (mio === corrente) stato(e.message, true);
  }
}
const pw = () => ({ "X-Password": encodeURIComponent($("password").value) });
const carica = (f) => analizza(() => chiama("/api/carica", { method: "POST", body: f, headers: { "X-Nome": encodeURIComponent(f.name), ...pw() } }));

$("file").addEventListener("change", (e) => { if (e.target.files[0]) carica(e.target.files[0]); e.target.value = ""; });
$("modulo").addEventListener("submit", (e) => {
  e.preventDefault();
  const percorso = $("percorso").value.trim();
  if (!percorso) return stato("Scrivi il percorso del file, per esempio H:\\Giochi\\setup.exe", true);
  analizza(() => chiama("/api/percorso", { method: "POST", body: JSON.stringify({ percorso }), headers: pw() }));
});
// Si accetta il rilascio in tutta la pagina: altrimenti il browser aprirebbe il file.
addEventListener("dragover", (e) => { e.preventDefault(); $("zona").classList.add("sopra"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("zona").classList.remove("sopra"); });
addEventListener("drop", (e) => {
  e.preventDefault();
  $("zona").classList.remove("sopra");
  if (e.dataTransfer.files[0]) carica(e.dataTransfer.files[0]);
});

function sezione(titolo, ...corpo) { return [el("h2", { textContent: titolo }), ...corpo]; }

function segnalazione(s) {
  const prove = s.prove.filter((p) => p.testo || p.dove);
  return el("li", {},
    el("div", { className: "testa" }, el("h3", { textContent: s.titolo }), el("span", { className: `grado ${s.gravita}`, textContent: GRADI[s.gravita] })),
    el("p", { textContent: s.spiegazione }),
    el("details", {}, el("summary", { textContent: "Dove l'ho trovato" }),
      ...prove.map((p) => el("pre", { textContent: p.testo ? `${p.dove}\n${p.testo}` : p.dove }))));
}

function mostra(r) {
  const [colore, titolo, spiega] = ESITI[r.esito];
  const firma = { valida: `Valida: ${r.firma.chi}`, assente: "Assente: non si può sapere chi l'ha creato", manomessa: "Non valida: file modificato", sconosciuta: "Non verificabile" }[r.firma.stato];
  const difesa = { pulito: "Nessuna minaccia trovata", minaccia: r.defender.nomi.join(", "), non_disponibile: "Controllo non riuscito" }[r.defender.stato];
  const dati = [["Microsoft Defender", difesa], ["Firma digitale", firma], ["Dimensione", dimensione(r.dimensione)]];
  if (r.informazioni.length) dati.push(["Che cos'è", r.informazioni.join(", ")]);
  if (r.programma) dati.push(["Programma", `${r.programma.architettura}, data dichiarata ${r.programma.data_dichiarata}`]);
  if (r.sha256) dati.push(["Impronta SHA-256", el("code", { textContent: r.sha256 })]);

  const azioni = el("div", { className: "azioni" });
  const scarica = el("button", { type: "button", className: "secondario", textContent: "Scarica il rapporto" });
  scarica.onclick = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: "application/json" }));
    el("a", { href: url, download: `rapporto-${r.nome}.json` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  azioni.append(scarica);
  if (r.sha256) azioni.append(el("a", { className: "bottone secondario", href: `https://www.virustotal.com/gui/file/${r.sha256}`, target: "_blank", rel: "noopener noreferrer", textContent: "Cerca l'impronta su VirusTotal" }));

  const parti = [
    el("section", { className: `verdetto ${colore}` },
      el("p", { className: "nome", textContent: r.nome }), el("h2", { textContent: titolo }), el("p", { textContent: spiega }),
      r.comportamenti.length ? el("p", { textContent: `In sintesi: ${r.comportamenti.join(", ").toLowerCase()}.` }) : null, azioni),
    ...sezione("In breve", el("dl", {}, ...dati.flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", {}, v)]))),
    ...sezione("Che cosa ho trovato", r.segnalazioni.length
      ? el("ul", { className: "elenco" }, ...r.segnalazioni.map(segnalazione))
      : el("p", { className: "tenue", textContent: "Nessuna regola è scattata." })),
  ];
  if (r.limiti.length) parti.push(...sezione("Che cosa non ho potuto controllare", el("ul", { className: "limiti" }, ...r.limiti.map((t) => el("li", { textContent: t })))));
  if (r.decodificati.length) parti.push(...sezione("Testo nascosto che ho decifrato", el("ul", { className: "elenco" }, ...r.decodificati.map((d) =>
    el("li", {}, el("details", {}, el("summary", { textContent: `${d.come}, in ${d.dove}` }), el("pre", { textContent: d.testo })))))));
  if (r.contenuto.length > 1) {
    const righe = r.contenuto.slice(1).sort((a, b) => b.sospetto - a.sospetto);
    parti.push(...sezione(`File contenuti (${righe.length})`, el("div", { className: "tabella", tabIndex: 0 }, el("table", {},
      el("thead", {}, el("tr", {}, ...["Nome", "Tipo", "Dimensione", "Esito"].map((t) => el("th", { textContent: t })))),
      el("tbody", {}, ...righe.map((c) => el("tr", {}, el("td", { textContent: c.nome, title: c.sha256 }), el("td", { textContent: c.tipo }),
        el("td", { className: "n", textContent: dimensione(c.dimensione) }),
        el("td", { className: c.sospetto ? "media" : "", textContent: c.sospetto ? "Da vedere" : c.tipo === "non aperto" ? "Non controllato" : "Niente" }))))))));
  }
  if (r.siti.length) parti.push(...sezione("Siti nominati nel file", el("p", { className: "tenue", textContent: "Compaiono nel testo: non significa che vengano contattati." }),
    el("details", {}, el("summary", { textContent: `Mostra i siti (${r.siti.length})` }),
      ...r.siti.map((s) => el("pre", { textContent: `${s.host}${s.comune ? " (comune)" : ""}\n${s.url.join("\n")}` })))));
  $("rapporto").replaceChildren(...parti);
  $("rapporto").hidden = false;
  $("rapporto").scrollIntoView({ block: "start" });
}
