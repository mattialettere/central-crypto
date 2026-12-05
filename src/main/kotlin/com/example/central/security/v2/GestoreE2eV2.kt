package com.example.central.security.v2

import com.example.central.data.model.E2eV2AddPrekeysRequest
import com.example.central.data.model.E2eV2Bundle
import com.example.central.data.model.E2eV2BundleDevice
import com.example.central.data.model.E2eV2Count
import com.example.central.data.model.E2eV2GroupBundle
import com.example.central.data.model.E2eV2OneTimePrekey
import com.example.central.data.model.E2eV2PublishRequest
import com.example.central.data.model.E2eV2SignedPrekey
import com.example.central.data.model.E2eV2Status
import com.example.central.security.KeyVault
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.ExperimentalTime
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/** Gli endpoint /e2e/v2 che servono al gestore (interfaccia piccola per i test). */
interface ServerE2eV2 {
    suspend fun pubblica(r: E2eV2PublishRequest): E2eV2Count
    suspend fun aggiungi(r: E2eV2AddPrekeysRequest): E2eV2Count
    suspend fun stato(): E2eV2Status
    suspend fun pacchetto(userId: String, conosciuti: List<String>): E2eV2Bundle
    /**
     * Questo dispositivo non apre piu' i messaggi di [dispositivo]: riparta
     * da capo e riconsegni [messaggi] ([fallback]: con la chiave v1).
     */
    suspend fun chiediRipristino(dispositivo: String, messaggi: List<String>, fallback: Boolean)
    /** Pacchetto di tutti i membri di un gruppo; null = niente v2 nei gruppi. */
    suspend fun pacchettoGruppo(chatId: String, conosciuti: List<String>): E2eV2GroupBundle? = null
}

/**
 * Dove il server ha messo il messaggio: [chat] e se e' un gruppo ([gruppo]
 * null = non si sa ancora, chat non in locale). Il contenuto cifrato deve
 * dire la stessa cosa (campo "g"), vedi [ProtocolloV2.chatCoerente].
 */
data class ContestoChat(val chat: String, val gruppo: Boolean?)

/**
 * Il protocollo v2 dentro l'app: chiavi del dispositivo, sessioni, buste.
 * Fase 4 della specifica (docs/forward-secrecy-v2.md): solo testo delle chat
 * 1:1, e solo quando il server lo abilita per entrambi gli account.
 *
 * Regola di fondo: in ogni dubbio [sigilla] restituisce null e l'app manda
 * v1 come oggi. Il v2 si usa solo quando TUTTI i dispositivi attivi di
 * entrambi gli account lo sanno leggere (`complete` del server), quindi
 * un'app gia' installata non riceve mai un messaggio che non sa aprire.
 *
 * Cosa resta sul dispositivo (archivio cifrato di [KeyVault], mai sul
 * server e mai nel backup), per account:
 * - prekey firmate private (ruotate ogni 7 giorni, tenute 30 in piu' per i
 *   messaggi in viaggio) e prekey monouso private (cancellate all'uso);
 * - lo stato delle sessioni, una per dispositivo dell'altro, con fino a
 *   [SESSIONI_VECCHIE] sessioni precedenti: servono quando due dispositivi
 *   avviano una sessione nello stesso momento (vedi [apri]);
 * - la chiave di firma di ogni contatto vista la prima volta.
 *
 * Il testo dei propri messaggi non e' nella busta (la si cifra per gli
 * altri): resta nella riga locale del messaggio. Per l'eco del server lo
 * si ricorda in memoria ([inviati]) e nell'archivio, finche' l'eco non
 * arriva: se l'app viene chiusa prima, il testo non va perso.
 */
@OptIn(ExperimentalTime::class)
class GestoreE2eV2(
    private val p: PrimitiveV2,
    private val vault: KeyVault,
    private val server: ServerE2eV2,
    private val mioDispositivo: suspend () -> String,
    private val adesso: () -> Long = { Clock.System.now().toEpochMilliseconds() },
    private val log: (String) -> Unit = {},
) {
    private val mutex = Mutex()
    private val b64 = Base64.Default

    /** Busta inviata da qui -> testo in chiaro, per l'eco del server. */
    private val inviati = Lru<String, String>(200)

    /** Id del messaggio -> testo: un messaggio v2 si decifra una volta sola. */
    private val letti = Lru<String, String>(500)

    private val pacchetti = HashMap<String, Pair<Long, E2eV2Bundle>>()
    private val pacchettiGruppo = HashMap<String, Pair<Long, E2eV2GroupBundle>>()
    private val mancanti = LinkedHashMap<String, Mancanti>()
    private val richiesti = HashSet<String>()
    private val ultimaPreparazione = HashMap<String, Long>()
    private val ultimoTentativo = HashMap<String, Long>()
    /** Account dell'ultimo giro: se cambia, il giro si fa subito. */
    private var ultimoAccount: String? = null

    // ── Chiavi del dispositivo ──────────────────────────────────────────

    /**
     * Pubblica o ruota la prekey firmata e ricarica le monouso. Non fa
     * niente se il server non ha il v2 attivo per questo account. [forza]
     * salta l'attesa fra due controlli.
     */
    suspend fun preparaChiavi(me: String, forza: Boolean = false) = mutex.withLock {
        if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me)) return@withLock
        val ora = adesso()
        // Senza chiavi locali (prima volta, logout e nuovo accesso nello
        // stesso processo) conta solo l'ultimo tentativo NON riuscito: un
        // giro andato bene prima del logout non deve far aspettare 6 ore un
        // dispositivo che sul server ora non ha chiavi.
        val haChiavi = vault.leggiV2(nome(me, "spkcur")) != null
        // Cambio di account sullo stesso telefono (il processo resta vivo,
        // per esempio per la posizione): sul server il dispositivo ha le
        // chiavi dell'account di prima, e aspettare il prossimo controllo
        // lascerebbe questo account sul v1 per ore. Si controlla subito.
        val cambioAccount = ultimoAccount != null && ultimoAccount != me
        ultimoAccount = me
        if (!forza && !cambioAccount) {
            val ultima = (if (haChiavi) ultimaPreparazione[me] else ultimoTentativo[me]) ?: 0L
            if (ora - ultima < (if (haChiavi) CONTROLLO_OGNI_MS else RICONTROLLO_MS)) return@withLock
        }
        // Finche' il giro non va a buon fine (interruttore spento, rete
        // assente, errore) si riprova presto: altrimenti chi apre l'app
        // prima che il v2 si accenda aspetterebbe 6 ore, e su Android il
        // servizio della posizione tiene vivo il processo anche chiudendo
        // l'app dalle recenti.
        ultimaPreparazione[me] = ora - CONTROLLO_OGNI_MS + RICONTROLLO_MS
        ultimoTentativo[me] = ora

        val st = server.stato()
        // Interruttore spento (E2E_V2_ENABLED): niente pubblicazioni ne'
        // rotazioni, come prima del v2. La ricezione dei v2 gia' arrivati
        // resta (e' passiva), cosi' nessun messaggio va perso.
        if (!st.enabled) return@withLock

        val ik = vault.requirePrivateKey(me)
        val idPub = b64.encode(p.x25519PublicKey(ik))
        val firmaPub = b64.encode(ProtocolloV2.firmaPubblica(p, ik))

        // Prekey firmata attuale: nuova se manca o ha piu' di 7 giorni.
        var spkId = vault.leggiV2(nome(me, "spkcur"))?.toLongOrNull()
        // Archivio vuoto (prima volta, o dopo un logout): le monouso che il
        // server avesse ancora non le apre piu' nessuno.
        val azzerato = spkId == null
        // Archivio nuovo: questo telefono non ha i messaggi v2 arrivati prima
        // e puo' chiederli agli altri telefoni dell'account (spec par. 10).
        if (azzerato) vault.scriviV2(nome(me, "trasf"), "nuovo")
        var spk = spkId?.let { leggiSpk(me, it) }
        val ruotata = spk == null || ora - spk.second > ROTAZIONE_SPK_MS
        if (ruotata) {
            var nuovo: Long
            do nuovo = u32Casuale() while (vault.leggiV2(nome(me, "spk_$nuovo")) != null)
            val priv = p.x25519PrivateKey()
            vault.scriviV2(nome(me, "spk_$nuovo"), b64.encode(priv) + "|" + ora)
            vault.scriviV2(nome(me, "spkcur"), nuovo.toString())
            spkId = nuovo
            spk = priv to ora
        }
        // Le vecchie restano 30 giorni dopo la loro sostituzione.
        for (n in vault.nomiV2(nome(me, "spk_"))) {
            val id = n.substringAfterLast('_').toLongOrNull() ?: continue
            if (id == spkId) continue
            val creata = leggiSpk(me, id)?.second ?: continue
            if (ora - creata > ROTAZIONE_SPK_MS + CONSERVA_SPK_MS) vault.scriviV2(n, null)
        }
        // Testi inviati di cui l'eco non e' mai arrivata (invio fallito).
        for (n in vault.nomiV2(nome(me, "out_"))) {
            val quando = vault.leggiV2(n)?.substringBefore('|')?.toLongOrNull() ?: 0L
            if (ora - quando > CONSERVA_INVIATI_MS) vault.scriviV2(n, null)
        }
        val spkPub = p.x25519PublicKey(spk.first)
        val firmata = E2eV2SignedPrekey(
            spkId!!, b64.encode(spkPub), b64.encode(ProtocolloV2.firmaPrekey(p, ik, spkId, spkPub)),
        )

        if (!st.published || azzerato) {
            // Si riparte da capo: le monouso locali non le ha il server, e
            // quelle del server (se ce ne sono) non le apre questo archivio.
            vault.nomiV2(nome(me, "opk_")).forEach { vault.scriviV2(it, null) }
            server.pubblica(
                E2eV2PublishRequest(idPub, firmaPub, firmata, nuoveMonouso(me, OPK_LOTTO), replaceOneTimePrekeys = true),
            )
            log("chiavi v2 pubblicate")
        } else if (ruotata || st.spkId != spkId || !st.media || !st.groups) {
            // !st.media / !st.groups: chiavi pubblicate da una build che non
            // apriva i file v2 o i v2 dei gruppi.
            val extra = if (st.oneTimePrekeys < OPK_MINIMO) nuoveMonouso(me, OPK_LOTTO - st.oneTimePrekeys) else emptyList()
            server.pubblica(E2eV2PublishRequest(idPub, firmaPub, firmata, extra))
        } else if (st.oneTimePrekeys < OPK_MINIMO) {
            server.aggiungi(E2eV2AddPrekeysRequest(nuoveMonouso(me, OPK_LOTTO - st.oneTimePrekeys)))
        }
        ultimaPreparazione[me] = ora
        ultimoTentativo.remove(me)
    }

    private fun nuoveMonouso(me: String, quante: Int): List<E2eV2OneTimePrekey> {
        var prossimo = vault.leggiV2(nome(me, "opkn"))?.toLongOrNull() ?: (u32Casuale() and 0x7FFFFFFF)
        val lista = List(quante.coerceIn(0, OPK_LOTTO)) {
            val id = prossimo
            prossimo = (prossimo + 1) and 0xFFFFFFFFL
            val priv = p.x25519PrivateKey()
            vault.scriviV2(nome(me, "opk_$id"), b64.encode(priv))
            E2eV2OneTimePrekey(id, b64.encode(p.x25519PublicKey(priv)))
        }
        vault.scriviV2(nome(me, "opkn"), prossimo.toString())
        return lista
    }

    private fun leggiSpk(me: String, id: Long): Pair<ByteArray, Long>? {
        val v = vault.leggiV2(nome(me, "spk_$id")) ?: return null
        return runCatching { b64.decode(v.substringBefore('|')) to v.substringAfter('|').toLong() }.getOrNull()
    }

    // ── Invio ───────────────────────────────────────────────────────────

    /**
     * Cifra [testo] per tutti i dispositivi di [altro] e per gli altri
     * dispositivi di [me]. Restituisce il `content` da inviare (con iv
     * [ProtocolloV2.MARCATORE_IV]) oppure null: allora si manda v1.
     *
     * [chiaveAltro]: la chiave d'identita' del contatto che l'app conosce
     * gia' (quella del v1). Il pacchetto del server deve avere la stessa.
     */
    suspend fun sigilla(
        me: String,
        altro: String,
        chiaveAltro: String,
        testo: String,
        /** Contenuto diverso dal testo: serve anche il via libera `media` del server. */
        contenutoMedia: Boolean = false,
        /** Chiave del file (foto, video, vocale, file): viaggia dentro la busta. */
        chiaveMedia: ByteArray? = null,
    ): String? = mutex.withLock {
        if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me) || altro == me) return@withLock null
        val mioDev = mioDispositivo()
        val ik = vault.requirePrivateKey(me)
        val mioId = p.x25519PublicKey(ik)
        val mioIdB64 = b64.encode(mioId)
        val miaFirma = b64.encode(ProtocolloV2.firmaPubblica(p, ik))

        val loro = pacchetto(me, altro) ?: return@withLock null
        if (!loro.enabled || !loro.complete || loro.devices.isEmpty()) return@withLock null
        if (contenutoMedia && !loro.media) return@withLock null
        if (loro.identityPublic != chiaveAltro) {
            log("v2: identita' del pacchetto diversa da quella nota, resto su v1")
            return@withLock null
        }
        val firmaLoro = loro.signingPublic ?: return@withLock null
        if (!fissaFirma(me, altro, chiaveAltro, firmaLoro)) return@withLock null

        val miei = pacchetto(me, me) ?: return@withLock null
        if (!miei.complete || miei.identityPublic != mioIdB64) return@withLock null
        // Anche gli altri miei dispositivi ricevono una copia: se uno non apre i file v2, v1.
        if (contenutoMedia && !miei.media) return@withLock null
        if (miei.devices.isNotEmpty() && miei.signingPublic != miaFirma) return@withLock null

        val destinatari = loro.devices.map { Triple(altro, chiaveAltro, it) } +
            miei.devices.filter { it.deviceId != mioDev }.map { Triple(me, mioIdB64, it) }
        val voci = mutableListOf<VoceBusta>()
        val daSalvare = mutableListOf<Pair<String, Archiviata>>()
        val contenuto = ProtocolloV2.contenutoInterno(testo, chiaveMedia)
        for ((utente, identita, dev) in destinatari) {
            val (voce, archiviata) = cifraPer(
                me, ik, mioId, mioDev, utente, identita, if (utente == me) miaFirma else firmaLoro, dev, contenuto,
            ) ?: return@withLock null
            voci += voce
            daSalvare += dev.deviceId to archiviata
        }
        // Si salva solo a busta completa: un errore a meta' lascia tutto com'era.
        daSalvare.forEach { (dev, s) -> scriviSessione(me, dev, s) }
        // Le prekey monouso e le richieste di ripristino del pacchetto sono
        // servite una volta: il prossimo invio ne chiede uno nuovo.
        if (destinatari.any { (_, _, d) -> d.reset || d.oneTimePrekey != null }) {
            pacchetti.remove(altro); pacchetti.remove(me)
        }
        val busta = BustaV2(mioDev, voci).codifica()
        // In locale la chiave del file sta nel contenuto, come per chi riceve.
        val locale = ProtocolloV2.unisciChiaveMedia(testo, chiaveMedia)
        inviati.put(busta, locale)
        vault.scriviV2(nome(me, "out_" + impronta(busta)), "${adesso()}|$locale")
        busta
    }

    /**
     * Cifra [contenuto] per un dispositivo: sessione esistente o avvio
     * nuovo. Non salva niente: lo stato aggiornato torna al chiamante, che
     * lo scrive solo quando tutta la busta e' pronta.
     */
    private fun cifraPer(
        me: String,
        ik: ByteArray,
        mioId: ByteArray,
        mioDev: String,
        utente: String,
        identita: String,
        firma: String,
        dev: E2eV2BundleDevice,
        contenuto: ByteArray,
    ): Pair<VoceBusta, Archiviata>? {
        val archiviata = leggiSessione(me, dev.deviceId)?.takeIf { it.utente == utente }
        // Il dispositivo ha chiesto il ripristino: la sessione attuale non
        // la sa piu' aprire, si rifa' l'avvio (quella resta fra le vecchie,
        // nel caso servisse ancora per i messaggi in viaggio).
        val esistente = archiviata?.attuale?.takeUnless { dev.reset }
            ?.let { runCatching { SessioneV2.importa(p, it.stato) }.getOrNull() }
        val sessione = esistente ?: avvia(ik, mioId, mioDev, b64.decode(identita), firma, dev) ?: return null
        val tipo = sessione.tipo
        val cif = sessione.cifra(contenuto)
        val voce = VoceBusta(dev.deviceId, tipo, cif.intestazione, cif.cifrato, sessione.prekeyInAttesa)
        val nuova = if (esistente != null) {
            archiviata.copy(attuale = Voce(archiviata.attuale.ek, sessione.esporta()))
        } else {
            val ek = sessione.prekeyInAttesa?.effimera?.let { b64.encode(it) }
            Archiviata(utente, Voce(ek, sessione.esporta()), archiviata?.tutte().orEmpty().take(SESSIONI_VECCHIE))
        }
        return voce to nuova
    }

    /**
     * Riconsegna: [testo] cifrato in v2 per il solo [dispositivo] di
     * [utente], che non aveva aperto il messaggio. Null se non si puo'
     * (chiavi diverse da quelle note, dispositivo sparito): allora la
     * riconsegna va con la chiave v1 della chat.
     */
    suspend fun sigillaPer(
        me: String,
        utente: String,
        chiaveUtente: String,
        dispositivo: String,
        testo: String,
        chiaveMedia: ByteArray? = null,
        /** Messaggio di un gruppo: la chat va nel contenuto ("g"), come all'invio. */
        gruppo: String? = null,
    ): String? =
        mutex.withLock {
            if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me)) return@withLock null
            val mioDev = mioDispositivo()
            if (dispositivo == mioDev) return@withLock null
            val ik = vault.requirePrivateKey(me)
            val mioId = p.x25519PublicKey(ik)
            val miaFirma = b64.encode(ProtocolloV2.firmaPubblica(p, ik))
            var pacc = pacchetto(me, utente) ?: return@withLock null
            if (pacc.devices.none { it.deviceId == dispositivo }) {
                pacchetti.remove(utente)
                pacc = pacchetto(me, utente) ?: return@withLock null
            }
            if (pacc.identityPublic != chiaveUtente) return@withLock null
            val firma = if (utente == me) miaFirma else pacc.signingPublic ?: return@withLock null
            if (utente == me) {
                if (pacc.signingPublic != miaFirma) return@withLock null
            } else if (!fissaFirma(me, utente, chiaveUtente, firma)) {
                return@withLock null
            }
            val dev = pacc.devices.first { it.deviceId == dispositivo }
            val (voce, archiviata) = cifraPer(
                me, ik, mioId, mioDev, utente, chiaveUtente, firma, dev,
                ProtocolloV2.contenutoInterno(testo, chiaveMedia, gruppo),
            ) ?: return@withLock null
            scriviSessione(me, dispositivo, archiviata)
            if (dev.reset || dev.oneTimePrekey != null) pacchetti.remove(utente)
            BustaV2(mioDev, listOf(voce)).codifica()
        }

    // ── Gruppi (spec par. 13) ──────────────────────────────────────────
    //
    // Nessuna chiave di gruppo nuova: un messaggio di gruppo e' una busta v2
    // con una voce per ogni dispositivo di ogni membro (e per gli altri
    // dispositivi di [me]), sulle stesse sessioni a coppie del 1:1. Il v2 si
    // usa solo se il server dice `complete`: tutti i dispositivi di tutti i
    // membri aprono i v2 dei gruppi. Altrimenti null, e l'app manda v1 con
    // la chiave del gruppo come prima.

    /**
     * Cifra [testo] per tutti i membri del gruppo [chat]. Il contenuto
     * interno porta "g" = [chat]. Null: si manda v1.
     */
    suspend fun sigillaGruppo(
        me: String,
        chat: String,
        testo: String,
        contenutoMedia: Boolean = false,
        chiaveMedia: ByteArray? = null,
    ): String? = mutex.withLock {
        if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me)) return@withLock null
        val mioDev = mioDispositivo()
        val ik = vault.requirePrivateKey(me)
        val mioId = p.x25519PublicKey(ik)
        val mioIdB64 = b64.encode(mioId)
        val miaFirma = b64.encode(ProtocolloV2.firmaPubblica(p, ik))

        val pacc = pacchettoGruppo(me, chat) ?: return@withLock null
        if (!pacc.enabled || !pacc.complete || pacc.chatId != chat) return@withLock null
        if (contenutoMedia && !pacc.media) return@withLock null
        val io = pacc.members.firstOrNull { it.userId == me } ?: return@withLock null
        if (io.identityPublic != mioIdB64) return@withLock null
        if (io.devices.isNotEmpty() && io.signingPublic != miaFirma) return@withLock null

        val destinatari = mutableListOf<Destinatario>()
        for (m in pacc.members) {
            if (m.devices.isEmpty()) continue
            val (identita, firma) = if (m.userId == me) {
                mioIdB64 to miaFirma
            } else {
                val id = m.identityPublic ?: return@withLock null
                val f = m.signingPublic ?: return@withLock null
                if (!fissaFirma(me, m.userId, id, f)) return@withLock null
                id to f
            }
            m.devices.filter { it.deviceId != mioDev }.forEach { destinatari += Destinatario(m.userId, identita, firma, it) }
        }
        if (destinatari.isEmpty()) return@withLock null

        val voci = mutableListOf<VoceBusta>()
        val daSalvare = mutableListOf<Pair<String, Archiviata>>()
        val contenuto = ProtocolloV2.contenutoInterno(testo, chiaveMedia, chat)
        for (d in destinatari) {
            val (voce, archiviata) = cifraPer(me, ik, mioId, mioDev, d.utente, d.identita, d.firma, d.dev, contenuto)
                ?: return@withLock null
            voci += voce
            daSalvare += d.dev.deviceId to archiviata
        }
        daSalvare.forEach { (dev, s) -> scriviSessione(me, dev, s) }
        if (destinatari.any { it.dev.reset || it.dev.oneTimePrekey != null }) pacchettiGruppo.remove(chat)
        val busta = BustaV2(mioDev, voci).codifica()
        val locale = ProtocolloV2.unisciChiaveMedia(testo, chiaveMedia)
        inviati.put(busta, locale)
        vault.scriviV2(nome(me, "out_" + impronta(busta)), "${adesso()}|$locale")
        busta
    }

    /** Un file per il gruppo [chat] puo' partire in v2? Come [mediaPossibili]. */
    suspend fun mediaPossibiliGruppo(me: String, chat: String): Boolean = mutex.withLock {
        if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me)) return@withLock false
        val pacc = pacchettoGruppo(me, chat) ?: return@withLock false
        pacc.enabled && pacc.complete && pacc.media && pacc.chatId == chat &&
            pacc.members.any { it.userId == me } && pacc.members.any { m -> m.devices.isNotEmpty() }
    }

    /** La composizione del gruppo e' cambiata: il prossimo invio chiede un pacchetto nuovo. */
    suspend fun dimenticaGruppo(chat: String) = mutex.withLock { pacchettiGruppo.remove(chat); Unit }

    private class Destinatario(val utente: String, val identita: String, val firma: String, val dev: E2eV2BundleDevice)

    private suspend fun pacchettoGruppo(me: String, chat: String): E2eV2GroupBundle? {
        val ora = adesso()
        val prima = pacchettiGruppo[chat]
        prima?.let { (quando, b) -> if (ora - quando < PACCHETTO_VALIDO_MS) return b }
        // Dispositivi gia' in sessione (niente prekey monouso consumate):
        // quelli dei membri noti dall'ultimo pacchetto, o tutti.
        val membri = prima?.second?.members?.map { it.userId }?.toSet()
        val conosciuti = vault.nomiV2(nome(me, "s_")).map { it.removePrefix(nome(me, "s_")) }
            .filter { dev -> membri == null || leggiSessione(me, dev)?.utente in membri }
        val b = runCatching { server.pacchettoGruppo(chat, conosciuti.take(150)) }
            .onFailure { log("v2: pacchetto del gruppo non disponibile (${it.message})") }
            .getOrNull() ?: return null
        pacchettiGruppo[chat] = ora to b
        return b
    }

    /** X3DH verso un dispositivo; null se la prekey firmata non torna. */
    private fun avvia(
        ik: ByteArray,
        mioId: ByteArray,
        mioDev: String,
        identita: ByteArray,
        firma: String,
        dev: E2eV2BundleDevice,
    ): SessioneV2? {
        val spkPub = b64.decode(dev.signedPrekey.public)
        if (!ProtocolloV2.verificaPrekey(p, b64.decode(firma), dev.signedPrekey.id, spkPub, b64.decode(dev.signedPrekey.signature))) {
            log("v2: firma della prekey non valida (${dev.deviceId.take(8)}), resto su v1")
            return null
        }
        val ek = p.x25519PrivateKey()
        val opk = dev.oneTimePrekey
        val (sk, _) = ProtocolloV2.x3dhIniziatore(p, ik, ek, identita, spkPub, opk?.let { b64.decode(it.public) })
        val ad = ProtocolloV2.datiAssociati(mioId, identita, mioDev, dev.deviceId)
        return SessioneV2.iniziatore(
            p, sk, ad, spkPub, p.x25519PrivateKey(),
            DatiPrekey(mioId, p.x25519PublicKey(ek), dev.signedPrekey.id, opk?.id),
        )
    }

    /** Pacchetto di chiavi, tenuto 30 secondi: ogni richiesta ha un costo. */
    private suspend fun pacchetto(me: String, utente: String): E2eV2Bundle? {
        val ora = adesso()
        pacchetti[utente]?.let { (quando, b) -> if (ora - quando < PACCHETTO_VALIDO_MS) return b }
        val conosciuti = vault.nomiV2(nome(me, "s_")).map { it.removePrefix(nome(me, "s_")) }
            .filter { leggiSessione(me, it)?.utente == utente }
        val b = runCatching { server.pacchetto(utente, conosciuti.take(50)) }
            .onFailure { log("v2: pacchetto non disponibile (${it.message})") }
            .getOrNull() ?: return null
        pacchetti[utente] = ora to b
        return b
    }

    /**
     * La chiave di firma di un contatto si fissa la prima volta (per la sua
     * identita'). Se il server ne presenta un'altra con la stessa identita',
     * qualcosa non va: niente v2.
     */
    private fun fissaFirma(me: String, altro: String, identita: String, firma: String): Boolean {
        val n = nome(me, "pin_$altro")
        val salvata = vault.leggiV2(n)
        if (salvata != null && salvata.substringBefore('|') == identita) {
            if (salvata.substringAfter('|') == firma) return true
            log("v2: chiave di firma del contatto cambiata, resto su v1")
            return false
        }
        vault.scriviV2(n, "$identita|$firma")
        return true
    }

    // ── Ricezione ───────────────────────────────────────────────────────

    /**
     * Questo dispositivo ha (o ha avuto) chiavi v2. Se no non puo' aver
     * scritto ne' ricevuto v2, e le riconsegne non lo riguardano: niente
     * chiamate in piu' al server per chi non usa il v2.
     */
    /**
     * Un file per [altro] puo' partire in v2? Stesse condizioni di
     * [sigilla] (pacchetti tenuti 30 secondi, quindi la busta che segue
     * usa gli stessi), senza cifrare niente. Serve prima di caricare il
     * file: la chiave con cui cifrarlo dipende dalla risposta.
     */
    suspend fun mediaPossibili(me: String, altro: String, chiaveAltro: String): Boolean = mutex.withLock {
        if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me) || altro == me) return@withLock false
        val loro = pacchetto(me, altro) ?: return@withLock false
        if (!loro.enabled || !loro.complete || !loro.media || loro.devices.isEmpty()) return@withLock false
        if (loro.identityPublic != chiaveAltro) return@withLock false
        val miei = pacchetto(me, me) ?: return@withLock false
        miei.complete && miei.media
    }

    // ── Trasferimento dello storico (spec par. 10) ──────────────────────

    /** Codice che QUESTO dispositivo (il nuovo) mostra, dalla sua prekey firmata attuale. */
    suspend fun mioCodiceTrasferimento(me: String, nonce: ByteArray): String? = mutex.withLock {
        val id = vault.leggiV2(nome(me, "spkcur"))?.toLongOrNull() ?: return@withLock null
        val spk = leggiSpk(me, id) ?: return@withLock null
        ProtocolloV2.codiceTrasferimento(mioDispositivo(), p.x25519PublicKey(spk.first), nonce)
    }

    /**
     * Codice di un altro dispositivo dell'account, calcolato dalla prekey
     * firmata del pacchetto (verificata con la nostra chiave di firma):
     * e' la stessa a cui andra' la chiave dell'archivio.
     */
    suspend fun codiceTrasferimento(me: String, dispositivo: String, nonce: ByteArray): String? = mutex.withLock {
        if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me)) return@withLock null
        val ik = vault.requirePrivateKey(me)
        val miaFirma = ProtocolloV2.firmaPubblica(p, ik)
        val miei = pacchetto(me, me) ?: return@withLock null
        if (miei.identityPublic != b64.encode(p.x25519PublicKey(ik))) return@withLock null
        val dev = miei.devices.firstOrNull { it.deviceId == dispositivo } ?: return@withLock null
        val spkPub = b64.decode(dev.signedPrekey.public)
        if (!ProtocolloV2.verificaPrekey(p, miaFirma, dev.signedPrekey.id, spkPub, b64.decode(dev.signedPrekey.signature))) {
            return@withLock null
        }
        ProtocolloV2.codiceTrasferimento(dispositivo, spkPub, nonce)
    }

    /** Quanti ALTRI dispositivi dell'account hanno le chiavi v2 (null se non si sa). */
    suspend fun altriMieiDispositiviV2(me: String): Int? = mutex.withLock {
        if (!vault.supportaV2 || !vault.hasLocalPrivateKey(me)) return@withLock null
        pacchetto(me, me)?.devices?.size
    }

    /** Busta v2 per un solo altro dispositivo dell'account. */
    suspend fun sigillaPerMioDispositivo(me: String, dispositivo: String, testo: String): String? {
        if (!vault.hasLocalPrivateKey(me)) return null
        val mioId = b64.encode(p.x25519PublicKey(vault.requirePrivateKey(me)))
        return sigillaPer(me, me, mioId, dispositivo, testo)
    }

    /** Apre una busta mandata da un altro dispositivo dell'account. */
    suspend fun apriDaMioDispositivo(me: String, busta: String): String? {
        if (!vault.hasLocalPrivateKey(me)) return null
        val mioId = b64.encode(p.x25519PublicKey(vault.requirePrivateKey(me)))
        return apri(me, null, me, mioId, busta)
    }

    /** Archivio cifrato con una chiave casuale: (iv || ciphertext, chiave). */
    fun cifraArchivio(dati: ByteArray): Pair<ByteArray, ByteArray> {
        val k = p.randomBytes(32)
        val iv = p.randomBytes(12)
        return (iv + p.aesGcmEncryptAad(k, iv, dati, AAD_ARCHIVIO)) to k
    }

    fun decifraArchivio(blob: ByteArray, chiave: ByteArray): ByteArray =
        p.aesGcmDecryptAad(chiave, blob.copyOfRange(0, 12), blob.copyOfRange(12, blob.size), AAD_ARCHIVIO)

    fun nonceTrasferimento(): ByteArray = p.randomBytes(16)

    // ── Backup della cronologia v2 ─────────────────────────────────────
    //
    // Chi ha un solo telefono e lo cambia (o esce e rientra) non avrebbe
    // nessuno da cui farsi trasferire i messaggi v2. Il backup va sul
    // server cifrato con una chiave derivata dalla chiave d'identita', che
    // al nuovo accesso si recupera con la password di recupero: chi non la
    // conosce (server compreso) non lo apre.

    private fun chiaveStorico(me: String): ByteArray? {
        if (!vault.hasLocalPrivateKey(me)) return null
        return ProtocolloV2.hkdf(p, vault.requirePrivateKey(me), SALE_STORICO, INFO_STORICO, 32)
    }

    /** iv(12) || AES-256-GCM, AAD "CV2-STORICO". null senza chiave d'identita'. */
    fun cifraStorico(me: String, dati: ByteArray): ByteArray? {
        val k = chiaveStorico(me) ?: return null
        val iv = p.randomBytes(12)
        return iv + p.aesGcmEncryptAad(k, iv, dati, AAD_STORICO)
    }

    /** null se non si apre (identita' cambiata, dati alterati). */
    fun decifraStorico(me: String, blob: ByteArray): ByteArray? {
        val k = chiaveStorico(me) ?: return null
        if (blob.size < 13) return null
        return runCatching {
            p.aesGcmDecryptAad(k, blob.copyOfRange(0, 12), blob.copyOfRange(12, blob.size), AAD_STORICO)
        }.getOrNull()
    }

    /** Chiave casuale di 32 byte per un file v2 (spec par. 9). */
    fun chiaveFile(): ByteArray = p.randomBytes(32)

    fun attivo(me: String): Boolean = vault.supportaV2 && vault.leggiV2(nome(me, "spkcur")) != null

    /** Testo di un messaggio v2 gia' decifrato in questa esecuzione. */
    fun giaLetto(idMessaggio: String): String? = letti.get(idMessaggio)

    /**
     * Apre una busta v2. [mittente] e' l'utente che il server indica come
     * autore, [chiaveMittente] la sua chiave d'identita' nota all'app.
     * Null se il messaggio non e' per questo dispositivo o non si apre: lo
     * stato non cambia (un tentativo fallito si puo' ripetere).
     */
    suspend fun apri(
        me: String,
        idMessaggio: String?,
        mittente: String,
        chiaveMittente: String?,
        content: String,
        /** E' gia' una riconsegna: se non si apre, la prossima va in v1. */
        riconsegna: Boolean = false,
        /** Chat in cui il server lo ha messo: null = nessun controllo (non e' un messaggio di chat). */
        contesto: ContestoChat? = null,
    ): String? =
        mutex.withLock {
            idMessaggio?.let { id -> letti.get(id)?.let { return@withLock it } }
            val busta = runCatching { BustaV2.decodifica(content) }.getOrNull() ?: return@withLock null
            val mioDev = mioDispositivo()
            if (busta.mittente == mioDev) {
                val n = nome(me, "out_" + impronta(content))
                val testo = inviati.get(content) ?: vault.leggiV2(n)?.substringAfter('|')
                if (testo != null) {
                    vault.scriviV2(n, null)
                    idMessaggio?.let { letti.put(it, testo) }
                }
                return@withLock testo
            }
            if (!vault.hasLocalPrivateKey(me)) return@withLock null
            val voce = busta.voce(mioDev) ?: run {
                // Il messaggio non e' stato cifrato per questo dispositivo
                // (il mittente non lo conosceva ancora): lo si fa riconsegnare.
                segnaMancante(busta.mittente, idMessaggio, riconsegna)
                return@withLock null
            }
            val testo = try {
                if (voce.tipo == ProtocolloV2.TIPO_PREKEY) apriPrekey(me, mittente, chiaveMittente, busta.mittente, mioDev, voce)
                else apriNormale(me, mittente, busta.mittente, voce)
            } catch (e: ErroreDecifraturaV2) {
                log("v2: messaggio non decifrato (${e.message})")
                segnaMancante(busta.mittente, idMessaggio, riconsegna)
                null
            } ?: return@withLock null
            if (contesto != null) {
                val g = runCatching { ProtocolloV2.gruppoContenutoInterno(testo) }.getOrNull()
                if (!ProtocolloV2.chatCoerente(g, contesto.chat, contesto.gruppo)) {
                    // Il server ha messo il messaggio in una chat diversa da
                    // quella per cui e' stato scritto: non lo si mostra.
                    log("v2: messaggio in una chat diversa da quella del mittente, scartato")
                    return@withLock null
                }
            }
            val (c, k) = ProtocolloV2.leggiContenutoInterno(testo)
            val chiaro = ProtocolloV2.unisciChiaveMedia(c, k)
            idMessaggio?.let { letti.put(it, chiaro) }
            chiaro
        }

    /**
     * Il messaggio era per questo dispositivo ma non si apre (sessione persa
     * o rimasta indietro, prekey non piu' disponibile, voce mancante): si
     * mette in coda la richiesta al dispositivo che lo ha scritto, che
     * ripartira' da capo con la sessione e lo riconsegnera'. Le richieste
     * partono a gruppi con [inviaRichieste].
     */
    private fun segnaMancante(dispositivo: String, idMessaggio: String?, fallback: Boolean) {
        val chiave = "$dispositivo|$idMessaggio|$fallback"
        if (idMessaggio != null && !richiesti.add(chiave)) return
        val coda = mancanti.getOrPut(dispositivo) { Mancanti() }
        if (idMessaggio != null && !idMessaggio.startsWith("pending_") && idMessaggio != "unknown") {
            (if (fallback) coda.inV1 else coda.messaggi) += idMessaggio
        }
    }

    /** Manda le richieste di ripristino e riconsegna accumulate. */
    suspend fun inviaRichieste() {
        val coda = mutex.withLock { mancanti.toMap().also { mancanti.clear() } }
        for ((dev, m) in coda) {
            for ((ids, fallback) in listOf(m.messaggi to false, m.inV1 to true)) {
                if (ids.isEmpty() && (fallback || m.inV1.isNotEmpty())) continue
                for (blocco in ids.toList().chunked(100).ifEmpty { listOf(emptyList()) }) {
                    runCatching { server.chiediRipristino(dev, blocco, fallback) }
                        .onSuccess { log("v2: chiesta la riconsegna di ${blocco.size} messaggi (${dev.take(8)})") }
                        .onFailure {
                            // Riprova al prossimo giro.
                            mutex.withLock {
                                blocco.forEach { id ->
                                    richiesti.remove("$dev|$id|$fallback")
                                    segnaMancante(dev, id, fallback)
                                }
                            }
                        }
                }
            }
        }
    }

    private class Mancanti(val messaggi: MutableSet<String> = LinkedHashSet(), val inV1: MutableSet<String> = LinkedHashSet())

    private fun apriPrekey(
        me: String,
        mittente: String,
        chiaveMittente: String?,
        devMittente: String,
        mioDev: String,
        voce: VoceBusta,
    ): ByteArray? {
        val x = voce.prekey ?: return null
        val ek = b64.encode(x.effimera)
        val archiviata = leggiSessione(me, devMittente)?.takeIf { it.utente == mittente }
        // Seconda (o terza...) voce dello stesso avvio: la sessione c'e' gia'.
        archiviata?.tutte()?.firstOrNull { it.ek == ek }?.let { esistente ->
            return decifraSu(me, devMittente, archiviata, esistente, voce)
        }
        // Avvio nuovo: l'identita' deve essere quella del mittente. Se
        // l'app non la conosce ancora (rete assente) non si consuma niente e
        // si chiede la riconsegna: il messaggio non deve restare vuoto.
        if (chiaveMittente == null) throw ErroreDecifraturaV2("chiave del mittente non disponibile")
        if (b64.encode(x.identita) != chiaveMittente) {
            log("v2: identita' nell'avvio diversa da quella del mittente")
            return null
        }
        val ik = vault.requirePrivateKey(me)
        val spk = leggiSpk(me, x.spkId)?.first ?: throw ErroreDecifraturaV2("prekey firmata non piu' disponibile")
        val opkNome = x.opkId?.let { nome(me, "opk_$it") }
        val opk = opkNome?.let { vault.leggiV2(it)?.let(b64::decode) ?: throw ErroreDecifraturaV2("prekey monouso gia' usata") }
        val sk = ProtocolloV2.x3dhRisponditore(p, ik, spk, opk, x.identita, x.effimera)
        val ad = ProtocolloV2.datiAssociati(x.identita, p.x25519PublicKey(ik), devMittente, mioDev)
        val s = SessioneV2.risponditore(p, sk, ad, spk)
        val (testo, _) = s.decifra(voce.intestazione, voce.cifrato)
        opkNome?.let { vault.scriviV2(it, null) }
        val vecchie = archiviata?.tutte().orEmpty().take(SESSIONI_VECCHIE)
        scriviSessione(me, devMittente, Archiviata(mittente, Voce(ek, s.esporta()), vecchie))
        return testo
    }

    /**
     * Messaggio normale: prima la sessione attuale, poi le precedenti. Se
     * due dispositivi hanno avviato una sessione l'uno verso l'altro nello
     * stesso momento, ciascuno ha sostituito la propria con quella
     * dell'altro: la risposta arriva su quella vecchia, che torna attuale e
     * le due parti si riallineano.
     */
    private fun apriNormale(me: String, mittente: String, devMittente: String, voce: VoceBusta): ByteArray? {
        val archiviata = leggiSessione(me, devMittente) ?: throw ErroreDecifraturaV2("nessuna sessione")
        // Sessione di un altro utente: il server attribuisce il messaggio a
        // qualcun altro. Niente ripristino, non e' una sessione persa.
        if (archiviata.utente != mittente) return null
        for (v in archiviata.tutte()) {
            try {
                return decifraSu(me, devMittente, archiviata, v, voce)
            } catch (_: ErroreDecifraturaV2) {
            } catch (_: Exception) {
            }
        }
        throw ErroreDecifraturaV2("nessuna sessione apre il messaggio")
    }

    private fun decifraSu(me: String, dev: String, a: Archiviata, v: Voce, voce: VoceBusta): ByteArray {
        val s = try {
            SessioneV2.importa(p, v.stato)
        } catch (e: Exception) {
            throw ErroreDecifraturaV2("stato non leggibile", e)
        }
        val (testo, _) = s.decifra(voce.intestazione, voce.cifrato)
        val aggiornata = Voce(v.ek, s.esporta())
        val altre = a.tutte().filter { it !== v }
        scriviSessione(me, dev, Archiviata(a.utente, aggiornata, altre.take(SESSIONI_VECCHIE)))
        return testo
    }

    // ── Archivio ────────────────────────────────────────────────────────

    private data class Voce(val ek: String?, val stato: String)

    private data class Archiviata(val utente: String, val attuale: Voce?, val vecchie: List<Voce>) {
        fun tutte(): List<Voce> = listOfNotNull(attuale) + vecchie
    }

    private fun leggiSessione(me: String, dev: String): Archiviata? {
        val json = vault.leggiV2(nome(me, "s_$dev")) ?: return null
        return runCatching {
            val o = Json.parseToJsonElement(json).jsonObject
            fun voce(e: JsonObject) = Voce(e["ek"]?.jsonPrimitive?.contentOrNull, e.getValue("s").jsonPrimitive.content)
            Archiviata(
                o.getValue("u").jsonPrimitive.content,
                (o["a"] as? JsonObject)?.let(::voce),
                (o["o"] as? JsonArray)?.map { voce(it.jsonObject) }.orEmpty(),
            )
        }.getOrNull()
    }

    private fun scriviSessione(me: String, dev: String, a: Archiviata) {
        fun voce(v: Voce) = buildJsonObject {
            v.ek?.let { put("ek", it) }
            put("s", v.stato)
        }
        val json = buildJsonObject {
            put("u", a.utente)
            a.attuale?.let { put("a", voce(it)) }
            put("o", buildJsonArray { a.vecchie.forEach { add(voce(it)) } })
        }
        vault.scriviV2(nome(me, "s_$dev"), json.toString())
    }

    private fun nome(me: String, cosa: String) = "${me}_$cosa"

    private fun impronta(busta: String): String =
        p.hmacSha256(ProtocolloV2.ZERO32, busta.encodeToByteArray()).take(16)
            .joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    private fun u32Casuale(): Long =
        p.randomBytes(4).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }

    private class Lru<K, V>(private val massimo: Int) {
        private val mappa = LinkedHashMap<K, V>()
        fun get(k: K): V? = mappa.remove(k)?.also { mappa[k] = it }
        fun put(k: K, v: V) {
            mappa.remove(k)
            mappa[k] = v
            while (mappa.size > massimo) mappa.remove(mappa.keys.first())
        }
    }

    companion object {
        private val AAD_ARCHIVIO = "CV2-ARCHIVIO".encodeToByteArray()
        private val AAD_STORICO = "CV2-STORICO".encodeToByteArray()
        private val SALE_STORICO = "CV2-STORICO-SALE".encodeToByteArray()
        private val INFO_STORICO = "CV2-STORICO-CHIAVE".encodeToByteArray()
        const val OPK_LOTTO = 100
        const val OPK_MINIMO = 20
        const val SESSIONI_VECCHIE = 3
        private const val GIORNO_MS = 24L * 60 * 60 * 1000
        const val ROTAZIONE_SPK_MS = 7 * GIORNO_MS
        const val CONSERVA_SPK_MS = 30 * GIORNO_MS
        /** Ogni quanto si chiede al server se le chiavi ci sono ancora (una GET leggera). */
        const val CONTROLLO_OGNI_MS = 30L * 60 * 1000
        /** Nuovo tentativo dopo un giro non riuscito o a interruttore spento. */
        const val RICONTROLLO_MS = 15L * 60 * 1000
        const val PACCHETTO_VALIDO_MS = 30_000L
        const val CONSERVA_INVIATI_MS = 7 * GIORNO_MS
    }
}
