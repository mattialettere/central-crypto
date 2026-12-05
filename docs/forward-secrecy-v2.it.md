> Copia della specifica interna dell'app (in italiano). La descrizione aggiornata
> in inglese e' [PROTOCOL-V2.md](../PROTOCOL-V2.md): fasi 1-7 completate; il
> trasferimento con codice (§10) e' stato sostituito dal backup cifrato della
> cronologia (PROTOCOL-V2.md §9); il pannello web e' un dispositivo v2.

# Protocollo E2E v2: forward secrecy

Stato: **fase 4**. Backend pronto (central-backend #48, invio spento; solo
tester con `E2E_V2_TESTERS`); libreria del protocollo verificata sui vettori;
l'app invia e riceve in v2 il **testo delle chat 1:1** quando il server lo
abilita per entrambi gli account. Tutto il resto (media, reazioni, messaggi
programmati, gruppi) resta v1.
Riferimento eseguibile e vettori: `testvectors/genera_vettori_v2.py` →
`testvectors/e2e-v2-vectors.json`.

| Dove | Cosa |
| --- | --- |
| `shared/.../security/v2/ProtocolloV2.kt` | X3DH, Double Ratchet (`SessioneV2`), busta (`BustaV2`), HKDF |
| `shared/.../security/v2/VerificaVettoriV2.kt` | controllo dei vettori, chiamato dalle tre suite |
| `app/.../util/TinkPrimitiveV2.kt` | primitive Android (Tink + javax) |
| `shared/src/nonAndroidMain/.../security/v2/PortablePrimitiveV2.kt` + `iosApp/iosApp/CentralEd25519.swift` | primitive iPhone (CryptoKit) |
| `shared/.../security/v2/GestoreE2eV2.kt` | chiavi del dispositivo, sessioni, invio e apertura delle buste (fase 4) |
| `shared/.../data/repository/ChatRepository.kt` | `sigillaV2` all'invio del testo 1:1, `decifraContenuto` in ricezione |
| `central-backend/routers/e2e_v2.py` | pubblicazione e consegna delle chiavi |

## 1. Obiettivo e garanzie

Oggi (v1) la chiave di una chat 1:1 è `SHA-256(X25519(identità_A, identità_B))`
e non cambia mai: chi ottiene una chiave d'identità privata decifra tutto lo
storico conservato sul server. Il v2 aggiunge la **forward secrecy**: ogni
messaggio ha una chiave propria, cancellata appena usata, e rubare oggi le
chiavi di un dispositivo non permette di leggere i messaggi v2 del passato.

Garanzie non negoziabili:

1. **I messaggi v1 restano leggibili per sempre**, su ogni dispositivo: la
   chiave d'identità X25519 non cambia, non viene mai cancellata, e il codice
   di decifratura v1 resta nell'app. Ripristino con passphrase, telefono
   nuovo, reinstallazione, pannello web ed export leggono lo storico v1 come
   oggi.
2. **Le build installate non si accorgono di niente**: il v2 si usa solo quando
   tutti i dispositivi coinvolti lo supportano (§7). In ogni altro caso il
   messaggio parte in v1, byte per byte come oggi.
3. **Android e iPhone sono lo stesso codice**: il protocollo vive in
   `shared/commonMain`, sopra primitive native (Tink/JCA su Android, CryptoKit
   su iPhone), verificate dagli stessi vettori.

Perché non libsignal: è AGPL-3.0, incompatibile con un'app proprietaria. Il
v2 segue le specifiche pubbliche di Signal (X3DH e Double Ratchet) con le
differenze indicate qui sotto.

## 2. Primitive e costanti

| Uso | Primitiva |
| --- | --- |
| Accordo di chiavi | X25519 (RFC 7748), chiavi grezze da 32 byte |
| Firma | Ed25519 (RFC 8032) |
| Derivazione | HKDF-SHA256 (RFC 5869), HMAC-SHA256 |
| Cifratura | AES-256-GCM, IV 12 byte, tag 16 byte |

| Costante | Valore |
| --- | --- |
| Prefisso del campo `content` | `CV2:` |
| Valore del campo `iv` | `v2` |
| info firma | `Central-v2-identity-signing` |
| info X3DH | `Central-v2-X3DH` |
| info ratchet | `Central-v2-ratchet` |
| info messaggio | `Central-v2-message` |
| Prefisso firmato della prekey | `CV2-SPK` |
| Messaggi saltati conservati al massimo | 1000 per sessione |

Notazione: `u32(n)` = 4 byte big-endian; `lp(x)` = lunghezza su 2 byte
big-endian seguita da `x`; `||` = concatenazione; `ZERO32` = 32 byte a zero.

## 3. Chiavi

### 3.1 Identità (account)

La chiave X25519 di oggi, `IK`, condivisa da tutti i dispositivi dell'account
e ripristinabile dal backup con passphrase. Non cambia. Il codice di sicurezza
(docs/codice-sicurezza.md) resta calcolato solo su di lei.

### 3.2 Chiave di firma (account)

```
seed = HKDF(ikm = IK_priv, salt = ZERO32, info = "Central-v2-identity-signing", L = 32)
SIG  = Ed25519 da seed
```

È deterministica: ogni dispositivo dell'account (anche dopo un ripristino)
ottiene la stessa. Il server pubblica `SIG_pub` accanto a `IK_pub`. Chi la
riceve la **fissa al primo uso** insieme a `IK_pub`; se cambia mentre `IK_pub`
resta uguale, il v2 verso quel contatto si sospende e si torna a v1 con un
avviso nei log (è un segnale di manomissione lato server).

Perché basta: anche con una prekey falsa il server non legge i messaggi,
perché X3DH include sempre `DH(EK_A, IK_B)` (§4) e serve `IK_B_priv`. La firma
protegge la forward secrecy da un server attivo, non la riservatezza.

Per lo stesso motivo un **dispositivo fantasma** aggiunto dal server alla lista
di Bob non legge niente: senza `IK_B_priv` non completa X3DH.

### 3.3 Chiavi del dispositivo

Ogni dispositivo genera e tiene solo per sé:

- **Prekey firmata** `SPK`, con un id `u32`. Firma:
  `Ed25519(SIG, "CV2-SPK" || u32(spk_id) || SPK_pub)`. Ruota ogni **7 giorni**;
  la privata precedente si cancella **30 giorni** dopo la rotazione (tempo per
  i messaggi in volo).
- **Prekey monouso** `OPK`, 100 alla volta, id `u32`. Si ricaricano quando sul
  server ne restano meno di 20. Ognuna si cancella appena usata.

Le private stanno nell'archivio cifrato del dispositivo (Keystore / Portachiavi
con `ThisDeviceOnly`), **mai nel backup con passphrase**.

## 4. Avvio della sessione (X3DH)

Alice (dispositivo `dA`) vuole scrivere a Bob (dispositivo `dB`). Scarica il
pacchetto di `dB`: `IK_B`, `SIG_B`, `SPK_B` + firma + id, e una `OPK_B` se ce
ne sono. Verifica la firma, genera un'effimera `EK_A` e calcola:

```
DH1 = X25519(IK_A,  SPK_B)
DH2 = X25519(EK_A,  IK_B)
DH3 = X25519(EK_A,  SPK_B)
DH4 = X25519(EK_A,  OPK_B)            # solo se c'era una OPK
SK  = HKDF(ikm = 0xFF*32 || DH1 || DH2 || DH3 [|| DH4], salt = ZERO32,
           info = "Central-v2-X3DH", L = 32)
AD  = "CV2" || IK_A_pub || IK_B_pub || lp(utf8(dA)) || lp(utf8(dB))
```

`AD` è fisso per la sessione e vale in entrambe le direzioni (chi ha avviato
la sessione sta sempre a sinistra). Legando gli id dei dispositivi, un
messaggio non si può spostare da un dispositivo a un altro dello stesso
account, che condividono `IK`.

`EK_A_priv` si cancella subito dopo il calcolo.

## 5. Double Ratchet

Come la specifica di Signal, con queste funzioni:

```
KDF_RK(rk, dh)  = HKDF(ikm = dh, salt = rk, info = "Central-v2-ratchet", L = 64) → (rk', ck)
KDF_CK(ck)      = (ck' = HMAC(ck, 0x02), mk = HMAC(ck, 0x01))
chiave, iv      = HKDF(ikm = mk, salt = ZERO32, info = "Central-v2-message", L = 44) → (32, 12)
intestazione    = DH_pub (32) || u32(pn) || u32(n)                  # 40 byte
cifrato         = AES-256-GCM(chiave, iv, testo, aad = AD || intestazione)
```

- Avvio: Alice genera la prima chiave del ratchet `DHs` e fa
  `(RK, CKs) = KDF_RK(SK, X25519(DHs, SPK_B))`. Bob parte con `DHs = SPK_B`,
  `RK = SK`.
- L'IV derivato da `mk` è sicuro perché ogni `mk` cifra un solo messaggio.
- Fuori ordine: si conservano al massimo 1000 chiavi saltate per sessione; le
  chiavi saltate più vecchie di 30 giorni si cancellano.
- Un messaggio che non si decifra **non modifica lo stato** (si lavora su una
  copia e la si conferma solo se il tag GCM torna).
- Finché Alice non ha ricevuto nessuna risposta, ogni suo messaggio è di tipo
  1 (prekey) e ripete i dati X3DH; dal primo messaggio di Bob decifrato in poi
  è di tipo 2.

## 6. Sul filo

Un messaggio resta **una riga** nella tabella `messages`; nessuna colonna
cambia significato:

| Campo | v1 (oggi) | v2 |
| --- | --- | --- |
| `content` | base64 del cifrato AES-GCM | `CV2:` + base64 del JSON busta |
| `iv` | base64 dell'IV | `v2` |
| `type`, `media_url`, ... | invariati | invariati |

JSON busta:

```json
{"v":2,"sd":"<dispositivo mittente>","r":[
  {"d":"<dispositivo destinatario>","t":1,"h":"<b64 intestazione>","c":"<b64 cifrato>",
   "x":{"ik":"<b64 IK_A>","ek":"<b64 EK_A>","spk":7,"opk":42}},
  {"d":"<altro dispositivo>","t":2,"h":"...","c":"..."}]}
```

`r` contiene una voce per **ogni dispositivo v2 attivo del destinatario e per
ogni altro dispositivo del mittente** (così i miei altri telefoni vedono anche
ciò che ho scritto). `x` c'è solo nel tipo 1; `opk` può essere `null`.

Testo in chiaro dentro ogni voce: JSON UTF-8 `{"c":"<content come oggi>"}`,
con `"k":"<b64 chiave del file>"` per i media (§9) e `"g":"<id della chat>"`
per i messaggi di gruppo (§7.2).

Il dispositivo che invia non ha una voce per sé: conserva il proprio testo in
chiaro nel database locale. **Regola per l'app**: una copia v2 scaricata dal
server che non si decifra non deve mai sovrascrivere un messaggio già
decifrato in locale.

## 7. Negoziazione e retrocompatibilità

Il mittente usa v2 verso una chat 1:1 solo se **tutte** queste condizioni
valgono, altrimenti invia v1 come oggi:

1. l'interruttore lato server è acceso (variabile Railway `E2E_V2_ENABLED`,
   spenta di default) e, se `E2E_V2_TESTERS` elenca degli account, mittente e
   destinatario sono entrambi nell'elenco;
2. ogni dispositivo **attivo** del destinatario ha chiavi v2 pubblicate;
3. ogni altro dispositivo attivo del mittente ha chiavi v2 pubblicate;
4. `SIG_pub` del destinatario coincide con quella fissata (§3.2).

Un dispositivo "ha chiavi v2" quando sul server c'è la sua riga in
`e2e_device_keys` pubblicata con l'identità attuale dell'account: non serve
un flag separato. Inoltre un account non è completo se negli ultimi 30 giorni
lo ha usato un'app **senza** identificativo di dispositivo (build molto
vecchie, `users.e2e_legacy_seen_at`); i browser non contano.

"Attivo" = non revocato e visto negli ultimi 30 giorni. Il pannello web non
conta (non decifra il v2 finché non diventa un dispositivo collegato: mostra
"Messaggio leggibile solo sui telefoni"). Il server calcola 2 e 3 e li
restituisce nel pacchetto di chiavi (`complete: true/false`).

Ogni dispositivo che ha pubblicato chiavi v2 riceve e decifra v2 **sempre**,
anche a interruttore spento: spegnere l'interruttore ferma solo gli invii.

| Situazione | Risultato |
| --- | --- |
| Mittente con build installata (1.9.x) | v1, non conosce il v2 |
| Destinatario con build vecchia | il mittente invia v1 |
| Account con un telefono aggiornato e uno vecchio | v1 finché il vecchio non si aggiorna, viene revocato o resta inattivo 30 giorni |
| Tutti aggiornati, interruttore acceso | v2 |
| Dispositivo vecchio che torna attivo | gli altri tornano a v1; i v2 inviati nel frattempo non sono leggibili su quel dispositivo |
| Backend nuovo, app vecchie | le API esistenti non cambiano: solo tabelle ed endpoint nuovi |

### 7.1 Interruttori (regola di mattia, 29/11)

Ogni parte si spegne da Railway e l'app torna al comportamento precedente,
senza una nuova release. Quello che è già arrivato resta leggibile.

| Variabile | Default | Spenta |
| --- | --- | --- |
| `E2E_V2_ENABLED` | `false` | nessun invio v2 e nessuna pubblicazione o rotazione di chiavi: tutto v1 come prima. I v2 già ricevuti si aprono comunque |
| `E2E_V2_TESTERS` | vuota | (lista) il v2 vale solo fra account entrambi nell'elenco |
| `E2E_V2_REDELIVERY` | `on` | `v1`: ogni riconsegna con la chiave v1 della chat; `off`: nessuna riconsegna (le richieste in sospeso restano e ripartono alla riaccensione) |
| `E2E_V2_GRUPPI` | `on` | tutti i gruppi tornano v1 con la chiave di gruppo |
| `E2E_V2_GRUPPI_MAX` | `60` | (numero) un gruppo con più dispositivi attivi in tutto resta v1 |

### 7.2 Gruppi (fase 6)

Niente chiave di gruppo nuova: un messaggio di gruppo è **una busta v2 con una
voce per ogni dispositivo attivo di ogni membro** (e per gli altri dispositivi
del mittente), sulle stesse sessioni a coppie del 1:1. La forward secrecy è la
stessa del 1:1; chi esce dal gruppo non ha più voci nei messaggi successivi.

- `GET /e2e/v2/groups/{chat_id}/bundles?known=…` restituisce
  `{chat_id, enabled, complete, media, members:[{user_id, identity_public,
  signing_public, devices}]}` per i membri di adesso. Solo per chi è membro.
- `complete` vale solo se: `E2E_V2_GRUPPI` acceso; ogni membro è completo come
  al §7; **ogni** dispositivo attivo con chiavi ha pubblicato `groups: true`;
  i dispositivi in tutto non superano `E2E_V2_GRUPPI_MAX`. Altrimenti
  `members` è vuoto, non si consuma nessuna OPK e l'app manda v1 con la chiave
  di gruppo, come prima.
- `groups: true` lo pubblicano solo le build che aprono i v2 dei gruppi e ne
  fanno le riconsegne. Le build 1.9.2 e precedenti non lo mandano: un gruppo con
  anche un solo loro dispositivo resta v1.
- Il contenuto interno porta `"g": chat_id`. Chi riceve controlla che sia la
  chat in cui il server ha messo il messaggio; un `"g"` in una chat 1:1, o un
  messaggio di gruppo senza `"g"`, si scarta. Così il server non può spostare
  un messaggio da una chat all'altra.
- Un membro appena entrato che non ha la voce (pacchetto tenuto 30 secondi)
  chiede la riconsegna come al §8. La riconsegna v1 usa la chiave di gruppo
  attuale del mittente; chi la riceve prova tutte le versioni che ha. Il server
  riconsegna solo messaggi scritti dopo l'ingresso di chi chiede.
- Restano v1 nei gruppi: messaggi programmati, reazioni, voti, bacheche.

## 8. Sessioni perse

Su iPhone il Portachiavi sopravvive alla reinstallazione, il database no: un
dispositivo può avere l'identità ma non le sessioni. Regole:

Fase 4 (come è implementato):

- Un messaggio che non si decifra resta senza testo (come un v1 rotto) e lo
  stato della sessione non cambia: un nuovo tentativo è sempre possibile.
- Un dispositivo senza sessione verso un altro, quando scrive, rifà X3DH.
  Chi riceve un tipo 1 con una `ek` mai vista adotta la sessione nuova e
  tiene le precedenti (fino a 3): così due avvii incrociati nello stesso
  istante si riallineano al primo messaggio successivo.
- Dopo un logout (archivio azzerato, stesso dispositivo) l'app ripubblica le
  chiavi con `replace_one_time_prekeys`: le monouso rimaste sul server non le
  aprirebbe più nessuno.
- **Regola (mattia, 29/11): un messaggio arriva sempre leggibile.** Niente
  consegne mancate per incompatibilità, errori, disconnessioni o logout.
- Ripristino e riconsegna: un dispositivo che riceve un messaggio v2 e non
  lo apre (sessione assente o rimasta indietro, prekey non più disponibile,
  voce per lui mancante) chiede `POST /e2e/v2/session-resets` al dispositivo
  che l'ha scritto, con gli id dei messaggi. Solo id, niente contenuto.
  - Il pacchetto che il mittente scarica segnala quel dispositivo con
    `reset: true` (e una prekey monouso nuova): il mittente rifà X3DH.
  - Il mittente legge `GET /e2e/v2/redelivery-requests`, prende il testo
    dalla propria riga locale e lo ricifra per il **solo** richiedente: in v2
    sulla sessione nuova, oppure con la chiave v1 della chat se il v2 non si
    può. `POST /e2e/v2/redeliveries`.
  - Il richiedente scarica `GET /e2e/v2/redeliveries`, aggiorna la riga e
    conferma (`/redeliveries/ack`): finché non conferma, la riconsegna resta.
  - Se anche la riconsegna v2 non si apre, la richiede con `fallback: true`
    e la prossima arriva in v1, che si apre sempre.
  - Il server accetta richieste solo per messaggi dell'altro, in una chat
    comune, arrivati **dopo** la pubblicazione delle chiavi del richiedente:
    un dispositivo nuovo non si fa riconsegnare lo storico (per quello c'è il
    trasferimento con conferma, §10).
  - Quando: all'apertura della lista chat e di una chat, e a ogni messaggio
    v2 ricevuto (al più ogni 30 secondi).
- I propri messaggi: il testo non è nella busta (è cifrata per gli altri), quindi
  chi scrive lo tiene in memoria e nell'archivio cifrato finché non arriva
  l'eco del server (al massimo 7 giorni): se l'app si chiude prima, il
  messaggio non resta vuoto.
- Limiti: il testo da riconsegnare deve essere ancora sul telefono che l'ha
  scritto; se quel telefono è spento, la riconsegna arriva quando si riaccende.
  La riconsegna in v1 non ha forward secrecy per quel messaggio (è il livello
  di oggi): è il prezzo della consegna garantita.

## 9. Media

Ogni file v2 ha una **chiave casuale propria** di 32 byte, usata nel formato
CEMD già esistente (docs MediaCrypto) e trasportata dentro il messaggio
cifrato (`"k"`). La chiave della chat non serve più ai media v2, quindi il
file sul bucket segue la stessa forward secrecy del messaggio. I media v1
restano leggibili come oggi.

## 10. Trasferimento dello storico con conferma (scelta di mattia, 29/11)

Quando l'account entra su un dispositivo nuovo `D2`:

1. `D2` pubblica le sue chiavi e mostra un codice di 6 cifre:
   `codice = primi 20 bit di SHA-256("CV2-LINK" || lp(utf8(id_D2)) || SPK_D2_pub || nonce) mod 10^6`,
   dove `nonce` (16 byte) viaggia nella richiesta.
2. Ogni altro dispositivo v2 dell'account (`D1`) riceve la richiesta
   "Trasferire i messaggi su <nome D2>?" e calcola lo stesso codice dal
   pacchetto di `D2`. Se il server avesse sostituito le chiavi di `D2`, i
   codici non coinciderebbero.
3. **Approvata**: `D1` crea un archivio con i messaggi v2 che ha in chiaro (id,
   contenuto, chiavi dei media), lo cifra con una chiave casuale AES-256-GCM,
   lo carica come blob temporaneo e manda a `D2`, in un messaggio v2 di
   controllo, chiave e SHA-256 del blob. `D2` lo importa, il server lo cancella
   subito (al più tardi dopo 7 giorni).
4. **Rifiutata, senza risposta entro 24 ore, o nessun altro dispositivo**: su
   `D2` si leggono solo i messaggi v2 futuri. Lo storico v1 è sempre leggibile.

Chi ruba identità e passphrase non ottiene il passato v2: servirebbe anche un
dispositivo vecchio sbloccato che approva.

## 11. Cosa non copre (per ora)

- Gruppi: v2 dalla fase 6 (§7.2) solo quando tutti i dispositivi dei membri
  lo aprono; altrimenti v1 con la chiave di gruppo per versione.
- Viaggio sicuro, SOS, bacheche, broadcast, città, export: buste v1 come oggi.
- Metadati (chi scrive a chi, quando) e zone sicure restano visibili al server.
- Chi ruba identità e passphrase può registrare un dispositivo nuovo e
  ricevere i messaggi **futuri** (come oggi): la forward secrecy protegge il
  passato. Il codice di sicurezza e l'elenco dispositivi restano la difesa.
- Pannello web: non legge i messaggi v2 fino alla fase 7.

## 12. API del backend previste (fase 2, solo aggiunte)

| Metodo | Percorso | Cosa fa |
| --- | --- | --- |
| PUT | `/e2e/v2/devices/me/keys` | pubblica o ruota `SIG_pub` + SPK firmata, aggiunge OPK (massimo 500 per dispositivo) |
| POST | `/e2e/v2/devices/me/prekeys` | ricarica le OPK |
| GET | `/e2e/v2/devices/me/status` | chiavi pubblicate, id della SPK, OPK rimaste, interruttore |
| GET | `/e2e/v2/groups/{chat_id}/bundles?known=…` | pacchetto di tutti i membri di un gruppo (§7.2) |
| GET | `/e2e/v2/bundles/{user_id}?known=…` | pacchetto di ogni dispositivo v2 attivo (consuma una OPK ciascuno, tranne quelli in `known`, già in sessione) + `complete` + `enabled`; solo fra amici o con una chat in comune |
| POST | `/e2e/v2/session-resets` | questo dispositivo non apre più i messaggi di `device_id` (`message_ids`, `fallback`): ripristino e riconsegna (§8) |
| GET/POST | `/e2e/v2/redelivery-requests`, `/e2e/v2/redeliveries`, `/e2e/v2/redeliveries/ack` | riconsegna dei messaggi non aperti (§8) |
| POST/GET | `/e2e/v2/link-requests` | richieste di trasferimento (§10), fase 5 |

Pubblicare non chiede la password: una prekey falsa non fa leggere niente,
perché X3DH include sempre `DH(EK_A, IK_B)`. Il server rifiuta identità
diversa da quella dell'account, firma non valida e chiave di firma diversa
fra i dispositivi. Al cambio d'identità (`PUT /users/me/public-key`) cancella
le chiavi v2 dell'utente. Le build installate non chiamano nessuno di questi
endpoint.

## 13. Fasi

1. Specifica e vettori (questo documento).
2. Backend: tabelle, endpoint, interruttore spento.
3. Libreria in `shared/commonMain` + primitive Ed25519/HKDF su Android e
   iPhone, test JVM e iOS sui vettori v2.
4. Chat 1:1 di testo in v2 solo per i tester (`E2E_V2_TESTERS`).
5. Media, reazioni, messaggi programmati, inoltri, trasferimento con
   conferma; poi accensione per tutti con release Android e iPhone sincronizzate.
6. Gruppi: buste a coppie per ogni dispositivo dei membri (§7.2).
7. Pannello web come dispositivo collegato.
8. Aggiornamento del repository pubblico central-crypto.
