"""Build firmware-analysis/MAP.md from the Ghidra export (functions.csv + string_xrefs.csv).

Usage: python -I make_map.py <analysis dir>
"""
import csv
import re
import sys
from collections import defaultdict
from pathlib import Path

root = Path(sys.argv[1])
funcs = list(csv.DictReader(open(root / "output" / "functions.csv", encoding="utf-8")))
sx = list(csv.DictReader(open(root / "output" / "string_xrefs.csv", encoding="utf-8")))

IDENT = re.compile(r"^[a-z][a-z0-9]*(_[a-z0-9]+)+$")
by_addr = {f["address"]: f for f in funcs}

# subsystem inventory from identifier-like strings (the firmware logs its own function names)
groups = defaultdict(list)  # prefix -> [(identifier, [addresses])]
for r in sx:
    s = r["string"]
    if not IDENT.match(s):
        continue
    addrs = r["functions"].split()
    groups[s.split("_")[0]].append((s, addrs))

total = len(funcs)
with_str = sum(1 for f in funcs if f["strings"])
code_bytes = sum(int(f["size_bytes"]) for f in funcs)

out = []
w = out.append
w("# Mi Smart Band 6 NFC - fw 1.0.6.20 - mappa delle funzioni\n")
w("Generato automaticamente da Ghidra 12.1.4 (script in `scripts/`). Nomi `guess_*` e sottosistemi sono **ipotesi** "
  "ricavate dalle stringhe di log del firmware, non simboli ufficiali.\n")
w("## Layout verificato\n")
w("- Immagine = file `.fw` senza i primi **0x400** byte di intestazione, mappata all'indirizzo **0x0** (ARM Cortex-M, Thumb-2, little endian).")
w("- Tabella dei vettori a `0x0`-`0x32b`; `Reset_Handler` a `0x32c`; SP iniziale `0x20034578`.")
w("- Codice da ~`0x32c` a ~`0x165000`; sopra ci sono stringhe di log, tabelle e dati ad alta entropia fino a `0x231243` (contenuto non identificato).")
w("- Prova della base: 839 stringhe su 1099 sono puntate da parole del file con questa base (<=33 con qualunque altra).")
w("- 7 vettori puntano a stub in RAM (`0x2000xxxx`): non sono mappati (codice copiato in RAM all'avvio).\n")
w("## Numeri\n")
w(f"- Funzioni: **{total}** (~{code_bytes // 1024} KB di codice), di cui {with_str} con almeno una stringa associata.")
w("- Copertura del codice ~80%: il resto e in parte dati letterali (pool di costanti, tabelle) e in parte codice non raggiunto da chiamate dirette né da puntatori con prologo `push {..,lr}` (foglie piccole, stub).")
w("- Funzioni rinominate `guess_*`: %d (una sola stringa identificatore snake_case nella funzione)\n" % sum(1 for f in funcs if f["name"].startswith("guess_")))

w("## Sottosistemi (dai nomi che il firmware scrive nei log)\n")
w("| Prefisso | Nomi | Cosa sembra |")
w("|---|---:|---|")
DESC = {
    "nfc": "stack carte NFC / trasporti (CASD, CRS, AID, APDU)",
    "apdu": "comandi APDU verso secure element",
    "alipay": "Alipay (task, GATT client)",
    "wxcodepay": "WeChat Pay (advertising)",
    "ecf": "(ipotesi) comandi ricevuti dall'app: HID, MTU, motore, promemoria",
    "hrm": "sensore cardiaco (HR, ECG, modalita sport/giornaliera)",
    "spo2": "ossigeno nel sangue",
    "cyttsp5": "controller touch Cypress CYTTSP5",
    "sys": "alimentazione / caricabatteria (timeout CC/CV/pre-charge)",
    "motor": "motore vibrazione",
    "app": "livello applicativo BLE (adv, HID)",
    "bx": "(ipotesi) canale cifrato e autorizzazione (channel manager, authorize controller)",
    "auth": "autenticazione e binding con l'app",
    "event": "eventi di binding (auth_bind_*)",
    "store": "salvataggio dati in flash (sonno, PPG, promemoria)",
    "do": "scritture/notifiche in ingresso (nuovo avviso, voce)",
    "handle": "gestori di comandi",
    "lazy": "sveglie / promemoria",
    "alarm": "sveglie",
    "reminder": "promemoria",
    "notification": "notifiche (ANCS)",
    "ancs": "Apple Notification Center Service",
    "scinence": "monitoraggio del sonno",
    "gsensor": "accelerometro (BMI260 / LSM6DSO)",
}
rows = sorted(groups.items(), key=lambda kv: -len(kv[1]))
for pfx, items in rows[:25]:
    w(f"| `{pfx}_*` | {len(items)} | {DESC.get(pfx, '')} |")
w("")

w("## Funzioni per sottosistema (indirizzi in Ghidra)\n")
for pfx, items in rows[:14]:
    w(f"### {pfx}_* ({DESC.get(pfx, 'da classificare')})\n")
    w("| Identificatore | Funzione/i |")
    w("|---|---|")
    for ident, addrs in sorted(items)[:12]:
        names = ", ".join(f"`{a[-6:]}`" for a in addrs[:3])
        w(f"| `{ident}` | {names} |")
    w("")

notable = [
    ("0000032c", "avvio: chiama 0x21c, 0x420 e uno stub a 0xdab68 (decodificato a mano)"),
    ("00000588", "log di avvio: ID flash e PSRAM, tipo di flash (W25Q256/GD25LQ256/DS25M4BA), motivo del reset (hardfault, watchdog, stack overflow)"),
    ("00105054", "altro punto con messaggi di reset hardfault / watchdog"),
    ("00063a78", "altro punto con messaggio di reset hardfault"),
    ("00000bc8", "SysInit (stringa 'SysInit')"),
    ("0001555c", "profile_task: task del profilo BLE"),
    ("00017a30", "tp_task: task del touch"),
    ("00052e9c", "'DFU TASK': aggiornamento firmware"),
    ("00052784", "messaggi DFU (get dfu task message)"),
    ("0001403c", "[OTA OPCM] invio dati"),
    ("00012480", "ECDH: chiave privata e pubblica dell'altro lato"),
    ("00012954", "binding: chiave AES e numero casuale"),
    ("00009650", "auth_confirm_req_handle"),
    ("000091e0", "auth2_verify_signature (invia apdu)"),
    ("0004e5e8", "bx_authorize_controller_init"),
    ("00051328", "bx_channel_manager_init"),
    ("0004df24", "handle_start_cloud_binding_cmd"),
    ("0002eda0", "[LCD] id, backlight, modo"),
    ("0002f69c", "ID e IC del display"),
    ("00010c30", "[USB] attach / detach (caricatore)"),
    ("00010f2c", "[APP VOICE ASSISTANT CONTROL]"),
    ("00014848", "app_set_adv_mode: advertising alipay/wxcodepay"),
    ("00013750", "nfc_selftest_process"),
    ("00013d50", "motor_set_custom"),
    ("0003cc80", "gsensor_init (BMI260 / LSM6DSO)"),
    ("00034260", "hrm_switch_ecg_mode"),
    ("00032114", "spo2_mode_switch"),
    ("00016480", "meteo: 'weather location', '[KONGMING]:forcase weather'"),
    ("00005e38", "code di sveglie (AlarmClockQueue2)"),
    ("00005f5c", "[Alarm] TriggerIndex"),
]

w("## Punti d'ingresso e funzioni notevoli\n")
w("| Indirizzo | Nome in Ghidra | Cosa fa (da stringhe verificate) |")
w("|---|---|---|")
missing = []
for a, why in notable:
    f = by_addr.get(a)
    if f is None:
        missing.append(a)
        continue
    w(f"| `{a[-6:]}` | `{f['name']}` | {why} |")
w("")
if missing:
    print("WARNING addresses not found as functions:", missing)

w("## Come usarla in Ghidra\n")
w("- Progetto: `ghidra-project/MiBand6.gpr` -> doppio clic su `fw_1.0.6.20.fw`.")
w("- `G` = vai a indirizzo. *Window > Defined Strings* per le stringhe; *Window > Function Window* per la lista.")
w("- Commenti di testata (plate) sulle funzioni elencano le stringhe che riferiscono e la categoria stimata.")
w("- `output/functions.csv`: tutte le funzioni (indirizzo, dimensione, chiamanti, categoria, stringhe).")
w("- `output/string_xrefs.csv`: per ogni stringa, le funzioni che la usano.\n")
w("## Limiti noti\n")
w("- ~%d funzioni non hanno nessuna stringa: restano `FUN_xxxxxxxx` (funzioni di supporto, matematica, driver)." % (total - with_str))
w("- Le categorie sono euristiche sulle stringhe; una funzione che logga un nome non e per forza quella con quel nome.")
w("- Gli handler in RAM, le periferiche (0x40000000+) e il SoC non sono modellati: i registri appaiono come indirizzi nudi.")
w("- Nessuna verifica su hardware: nulla e stato eseguito ne scritto sulla band.\n")

(root / "MAP.md").write_text("\n".join(out), encoding="utf-8")
print("MAP.md written:", len(out), "lines;", len(groups), "identifier prefixes")
