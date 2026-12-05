package com.example.central.security.v2

import kotlinx.serialization.json.JsonPrimitive

import kotlin.io.encoding.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/*
 * Protocollo E2E v2 di Central: forward secrecy con X3DH + Double Ratchet.
 *
 * Specifica: docs/forward-secrecy-v2.md. Riferimento eseguibile e vettori:
 * testvectors/genera_vettori_v2.py -> testvectors/e2e-v2-vectors.json.
 *
 * Questo codice e' lo stesso su Android e su iPhone: cambiano solo le
 * primitive sotto ([PrimitiveV2]). Non sostituisce niente del v1: i messaggi
 * di oggi si decifrano come sempre, con il codice di sempre.
 *
 * Fase 3: la libreria esiste ed e' verificata sui vettori, ma l'app non la
 * usa ancora per inviare o ricevere.
 */

/** Le operazioni di base che il protocollo chiede alla piattaforma. */
interface PrimitiveV2 {
    fun randomBytes(count: Int): ByteArray

    fun x25519PrivateKey(): ByteArray

    @Throws(Exception::class)
    fun x25519PublicKey(privateKey: ByteArray): ByteArray

    /** Segreto X25519 grezzo (32 byte). */
    @Throws(Exception::class)
    fun x25519SharedSecret(privateKey: ByteArray, publicKey: ByteArray): ByteArray

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray

    /** AES-256-GCM, tag 128 bit in coda, con dati associati. */
    fun aesGcmEncryptAad(key: ByteArray, iv: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray

    /** Lancia se tag, chiave o dati associati non tornano. */
    @Throws(Exception::class)
    fun aesGcmDecryptAad(key: ByteArray, iv: ByteArray, ciphertextAndTag: ByteArray, aad: ByteArray): ByteArray

    /** Chiave pubblica Ed25519 (32 byte) dal seme di 32 byte (RFC 8032). */
    @Throws(Exception::class)
    fun ed25519PublicKey(seed: ByteArray): ByteArray

    /** Firma Ed25519 (64 byte). Puo' essere non deterministica (CryptoKit). */
    @Throws(Exception::class)
    fun ed25519Sign(seed: ByteArray, message: ByteArray): ByteArray

    fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean
}

/** Un messaggio v2 che non si decifra: manomesso, chiave sbagliata, sessione persa. */
class ErroreDecifraturaV2(messaggio: String, causa: Throwable? = null) : Exception(messaggio, causa)

object ProtocolloV2 {
    const val PREFISSO_BUSTA = "CV2:"
    const val MARCATORE_IV = "v2"
    const val TIPO_PREKEY = 1
    const val TIPO_NORMALE = 2
    const val MAX_SALTATI = 1000

    internal val TAG = "CV2".encodeToByteArray()
    internal val INFO_FIRMA = "Central-v2-identity-signing".encodeToByteArray()
    internal val INFO_X3DH = "Central-v2-X3DH".encodeToByteArray()
    internal val INFO_RATCHET = "Central-v2-ratchet".encodeToByteArray()
    internal val INFO_MESSAGGIO = "Central-v2-message".encodeToByteArray()
    internal val PREFISSO_FIRMA_SPK = "CV2-SPK".encodeToByteArray()
    internal val ZERO32 = ByteArray(32)
    private val PAD_X3DH = ByteArray(32) { 0xFF.toByte() }

    /** Un messaggio e' v2 se il campo iv porta il marcatore (spec §6). */
    fun eV2(iv: String?, content: String?): Boolean =
        iv == MARCATORE_IV && content?.startsWith(PREFISSO_BUSTA) == true

    // ── HKDF-SHA256 (RFC 5869) ──────────────────────────────────────────

    fun hkdf(p: PrimitiveV2, ikm: ByteArray, salt: ByteArray, info: ByteArray, lunghezza: Int): ByteArray {
        require(lunghezza in 1..255 * 32)
        val prk = p.hmacSha256(if (salt.isEmpty()) ZERO32 else salt, ikm)
        val out = ByteArray(lunghezza)
        var t = ByteArray(0)
        var scritti = 0
        var i = 1
        while (scritti < lunghezza) {
            t = p.hmacSha256(prk, t + info + byteArrayOf(i.toByte()))
            val n = minOf(t.size, lunghezza - scritti)
            t.copyInto(out, scritti, 0, n)
            scritti += n
            i++
        }
        return out
    }

    // ── Chiave di firma derivata dall'identita' (spec §3.2) ─────────────

    fun semeFirma(p: PrimitiveV2, identitaPrivata: ByteArray): ByteArray =
        hkdf(p, identitaPrivata, ZERO32, INFO_FIRMA, 32)

    fun firmaPubblica(p: PrimitiveV2, identitaPrivata: ByteArray): ByteArray =
        p.ed25519PublicKey(semeFirma(p, identitaPrivata))

    fun datiFirmatiPrekey(spkId: Long, spkPubblica: ByteArray): ByteArray =
        PREFISSO_FIRMA_SPK + u32(spkId) + spkPubblica

    fun firmaPrekey(p: PrimitiveV2, identitaPrivata: ByteArray, spkId: Long, spkPubblica: ByteArray): ByteArray =
        p.ed25519Sign(semeFirma(p, identitaPrivata), datiFirmatiPrekey(spkId, spkPubblica))

    fun verificaPrekey(p: PrimitiveV2, firmaPub: ByteArray, spkId: Long, spkPubblica: ByteArray, firma: ByteArray): Boolean =
        runCatching { p.ed25519Verify(firmaPub, datiFirmatiPrekey(spkId, spkPubblica), firma) }.getOrDefault(false)

    // ── X3DH (spec §4) ──────────────────────────────────────────────────

    fun datiAssociati(
        identitaIniziatore: ByteArray,
        identitaRisponditore: ByteArray,
        dispositivoIniziatore: String,
        dispositivoRisponditore: String,
    ): ByteArray = TAG + identitaIniziatore + identitaRisponditore +
        lp(dispositivoIniziatore.encodeToByteArray()) + lp(dispositivoRisponditore.encodeToByteArray())

    /** Segreto della sessione per chi la avvia, piu' i DH intermedi (per i vettori). */
    fun x3dhIniziatore(
        p: PrimitiveV2,
        identitaPrivata: ByteArray,
        effimeraPrivata: ByteArray,
        identitaAltro: ByteArray,
        spkAltro: ByteArray,
        opkAltro: ByteArray?,
    ): Pair<ByteArray, List<ByteArray>> {
        val parti = buildList {
            add(p.x25519SharedSecret(identitaPrivata, spkAltro))
            add(p.x25519SharedSecret(effimeraPrivata, identitaAltro))
            add(p.x25519SharedSecret(effimeraPrivata, spkAltro))
            if (opkAltro != null) add(p.x25519SharedSecret(effimeraPrivata, opkAltro))
        }
        return segretoX3dh(p, parti) to parti
    }

    fun x3dhRisponditore(
        p: PrimitiveV2,
        identitaPrivata: ByteArray,
        spkPrivata: ByteArray,
        opkPrivata: ByteArray?,
        identitaAltro: ByteArray,
        effimeraAltro: ByteArray,
    ): ByteArray {
        val parti = buildList {
            add(p.x25519SharedSecret(spkPrivata, identitaAltro))
            add(p.x25519SharedSecret(identitaPrivata, effimeraAltro))
            add(p.x25519SharedSecret(spkPrivata, effimeraAltro))
            if (opkPrivata != null) add(p.x25519SharedSecret(opkPrivata, effimeraAltro))
        }
        return segretoX3dh(p, parti)
    }

    private fun segretoX3dh(p: PrimitiveV2, parti: List<ByteArray>): ByteArray =
        hkdf(p, parti.fold(PAD_X3DH) { acc, b -> acc + b }, ZERO32, INFO_X3DH, 32)

    // ── Contenuto in chiaro di una voce (spec §6) ───────────────────────

    fun contenutoInterno(content: String, chiaveMedia: ByteArray? = null, gruppo: String? = null): ByteArray =
        buildJsonObject {
            put("c", content)
            if (chiaveMedia != null) put("k", Base64.Default.encode(chiaveMedia))
            // Messaggio di gruppo: la chat e' dentro la parte cifrata, cosi'
            // il server non puo' spostarlo in un'altra chat (spec par. 13).
            if (gruppo != null) put("g", gruppo)
        }.toString().encodeToByteArray()

    /** Il gruppo dichiarato nel contenuto interno ("g"), null per un messaggio 1:1. */
    fun gruppoContenutoInterno(byte: ByteArray): String? =
        Json.parseToJsonElement(byte.decodeToString()).jsonObject["g"]?.jsonPrimitive?.contentOrNull

    /**
     * Il messaggio sta nella chat in cui il server lo ha messo? [gruppo]
     * del contenuto; [chat] quella del server; [eGruppo] se la chat e' un
     * gruppo (null: non si sa, chat non ancora in locale).
     * - con "g": deve essere proprio questa chat, e non una chat 1:1;
     * - senza "g": non puo' essere un gruppo (i v2 dei gruppi lo hanno sempre).
     */
    fun chatCoerente(gruppo: String?, chat: String?, eGruppo: Boolean?): Boolean =
        if (gruppo != null) chat == gruppo && eGruppo != false else eGruppo != true

    /**
     * Sul telefono la chiave di un file v2 vive dentro il contenuto della
     * riga (Room non ha una colonna apposta): `{"k": ...}` per foto, video e
     * vocali, che non hanno altro contenuto; un campo "k" in piu' nel JSON
     * di un file. Sul filo invece viaggia separata, nel contenuto interno
     * (spec par. 6 e 9). Solo per i tipi media: un testo non si tocca.
     */
    fun unisciChiaveMedia(content: String, chiave: ByteArray?): String {
        if (chiave == null) return content
        val base = if (content.isBlank()) JsonObject(emptyMap())
            else runCatching { Json.parseToJsonElement(content) as? JsonObject }.getOrNull() ?: return content
        return JsonObject(base + ("k" to JsonPrimitive(Base64.Default.encode(chiave)))).toString()
    }

    /** Il contrario di [unisciChiaveMedia]: (contenuto senza chiave, chiave o null). */
    fun separaChiaveMedia(content: String?): Pair<String?, ByteArray?> {
        val o = content?.let { runCatching { Json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
            ?: return content to null
        val k = (o["k"] as? JsonPrimitive)?.contentOrNull
            ?.let { runCatching { Base64.Default.decode(it) }.getOrNull() }
            ?.takeIf { it.size == 32 } ?: return content to null
        val resto = JsonObject(o - "k")
        return (if (resto.isEmpty()) "" else resto.toString()) to k
    }

    // ── Trasferimento dello storico (spec par. 10) ──────────────────────

    /**
     * Codice di 6 cifre che il telefono nuovo mostra e l'altro ricalcola:
     * primi 20 bit di SHA-256("CV2-LINK" || lp(id) || SPK_pub || nonce),
     * modulo 10^6. Se il server sostituisse le chiavi del nuovo, i due
     * codici non coinciderebbero.
     */
    fun codiceTrasferimento(idDispositivo: String, spkPubblica: ByteArray, nonce: ByteArray): String {
        val h = Sha256.digest("CV2-LINK".encodeToByteArray() + lp(idDispositivo.encodeToByteArray()) + spkPubblica + nonce)
        val venti = ((h[0].toInt() and 0xFF) shl 12) or ((h[1].toInt() and 0xFF) shl 4) or ((h[2].toInt() and 0xFF) ushr 4)
        return (venti % 1_000_000).toString().padStart(6, '0')
    }

    /** SHA-256 in esadecimale (impronta dell'archivio trasferito). */
    fun sha256Hex(dati: ByteArray): String = Sha256.hex(dati)

    /** (content, chiave del media o null). */
    fun leggiContenutoInterno(byte: ByteArray): Pair<String, ByteArray?> {
        val o = Json.parseToJsonElement(byte.decodeToString()).jsonObject
        val c = o.getValue("c").jsonPrimitive.content
        val k = o["k"]?.jsonPrimitive?.contentOrNull?.let { Base64.Default.decode(it) }
        return c to k
    }
}

// ── Busta sul filo (spec §6) ────────────────────────────────────────────

/** Dati X3DH che accompagnano i messaggi finche' l'altro non risponde. */
data class DatiPrekey(
    val identita: ByteArray,
    val effimera: ByteArray,
    val spkId: Long,
    val opkId: Long?,
)

data class VoceBusta(
    val dispositivo: String,
    val tipo: Int,
    val intestazione: ByteArray,
    val cifrato: ByteArray,
    val prekey: DatiPrekey? = null,
)

data class BustaV2(val mittente: String, val voci: List<VoceBusta>) {

    /** Il valore del campo content: "CV2:" + base64 del JSON. */
    fun codifica(): String {
        val b64 = Base64.Default
        val json = buildJsonObject {
            put("v", 2)
            put("sd", mittente)
            put("r", buildJsonArray {
                for (v in voci) add(buildJsonObject {
                    put("d", v.dispositivo)
                    put("t", v.tipo)
                    put("h", b64.encode(v.intestazione))
                    put("c", b64.encode(v.cifrato))
                    v.prekey?.let { x ->
                        put("x", buildJsonObject {
                            put("ik", b64.encode(x.identita))
                            put("ek", b64.encode(x.effimera))
                            put("spk", x.spkId)
                            if (x.opkId != null) put("opk", x.opkId) else put("opk", JsonNull)
                        })
                    }
                })
            })
        }
        return ProtocolloV2.PREFISSO_BUSTA + b64.encode(json.toString().encodeToByteArray())
    }

    fun voce(dispositivo: String): VoceBusta? = voci.firstOrNull { it.dispositivo == dispositivo }

    companion object {
        fun decodifica(content: String): BustaV2 {
            require(content.startsWith(ProtocolloV2.PREFISSO_BUSTA)) { "non e' una busta v2" }
            val b64 = Base64.Default
            val o = Json.parseToJsonElement(
                b64.decode(content.removePrefix(ProtocolloV2.PREFISSO_BUSTA)).decodeToString()
            ).jsonObject
            require(o.getValue("v").jsonPrimitive.int == 2) { "versione della busta sconosciuta" }
            val voci = (o.getValue("r") as JsonArray).map { e ->
                val v = e.jsonObject
                VoceBusta(
                    dispositivo = v.getValue("d").jsonPrimitive.content,
                    tipo = v.getValue("t").jsonPrimitive.int,
                    intestazione = b64.decode(v.getValue("h").jsonPrimitive.content),
                    cifrato = b64.decode(v.getValue("c").jsonPrimitive.content),
                    prekey = (v["x"] as? JsonObject)?.let { x ->
                        DatiPrekey(
                            identita = b64.decode(x.getValue("ik").jsonPrimitive.content),
                            effimera = b64.decode(x.getValue("ek").jsonPrimitive.content),
                            spkId = x.getValue("spk").jsonPrimitive.content.toLong(),
                            opkId = x["opk"]?.jsonPrimitive?.contentOrNull?.toLongOrNull(),
                        )
                    },
                )
            }
            return BustaV2(o.getValue("sd").jsonPrimitive.content, voci)
        }
    }
}

// ── Double Ratchet (spec §5) ────────────────────────────────────────────

/**
 * Lo stato di una sessione fra due dispositivi. Non e' thread-safe: chi la
 * usa la serializza ([esporta]) dopo ogni messaggio, sotto un lock per
 * coppia di dispositivi.
 *
 * Un messaggio che non si decifra NON cambia lo stato: si lavora su una
 * copia e la si conferma solo se il tag GCM torna.
 */
class SessioneV2 private constructor(
    private val p: PrimitiveV2,
    private var ad: ByteArray,
    private var rk: ByteArray,
    private var dhsPrivata: ByteArray,
    private var dhr: ByteArray?,
    private var cks: ByteArray?,
    private var ckr: ByteArray?,
    private var ns: Long,
    private var nr: Long,
    private var pn: Long,
    private val saltate: LinkedHashMap<String, ByteArray>,
    /** Dati X3DH da ripetere finche' l'altro non ha risposto. */
    var prekeyInAttesa: DatiPrekey?,
    private val nuovaChiave: () -> ByteArray,
) {
    /** Tipo della prossima voce cifrata: 1 finche' l'altro non risponde. */
    val tipo: Int get() = if (prekeyInAttesa != null) ProtocolloV2.TIPO_PREKEY else ProtocolloV2.TIPO_NORMALE

    class Cifrato(val intestazione: ByteArray, val cifrato: ByteArray, val chiaveMessaggio: ByteArray)

    fun cifra(testo: ByteArray): Cifrato {
        val (nuovaCatena, mk) = kdfCk(cks ?: error("sessione senza catena di invio"))
        cks = nuovaCatena
        val intestazione = intestazione(p.x25519PublicKey(dhsPrivata), pn, ns)
        ns++
        val (chiave, iv) = chiaviMessaggio(mk)
        return Cifrato(intestazione, p.aesGcmEncryptAad(chiave, iv, testo, ad + intestazione), mk)
    }

    /** Il testo in chiaro e la chiave usata (solo per i vettori). */
    fun decifra(intestazione: ByteArray, cifrato: ByteArray): Pair<ByteArray, ByteArray> {
        val prova = copia()
        val risultato = prova.decifraSuQuesta(intestazione, cifrato)
        prova.prekeyInAttesa = null // l'altro ha risposto: sessione confermata
        adotta(prova)
        return risultato
    }

    private fun decifraSuQuesta(intestazione: ByteArray, cifrato: ByteArray): Pair<ByteArray, ByteArray> {
        if (intestazione.size != 40) throw ErroreDecifraturaV2("intestazione di lunghezza errata")
        val dh = intestazione.copyOfRange(0, 32)
        val pnMsg = leggiU32(intestazione, 32)
        val n = leggiU32(intestazione, 36)
        val mk = saltate.remove(chiaveSaltata(dh, n)) ?: run {
            if (dhr == null || !dh.contentEquals(dhr!!)) {
                salta(pnMsg)
                passoDh(dh)
            }
            salta(n)
            val (nuovaCatena, mk) = kdfCk(ckr!!)
            ckr = nuovaCatena
            nr++
            mk
        }
        val (chiave, iv) = chiaviMessaggio(mk)
        val testo = try {
            p.aesGcmDecryptAad(chiave, iv, cifrato, ad + intestazione)
        } catch (e: Exception) {
            throw ErroreDecifraturaV2("messaggio manomesso o chiave sbagliata", e)
        }
        return testo to mk
    }

    private fun salta(finoA: Long) {
        val catena = ckr ?: return
        if (finoA - nr > ProtocolloV2.MAX_SALTATI) throw ErroreDecifraturaV2("troppi messaggi saltati")
        var ck = catena
        while (nr < finoA) {
            val (nuova, mk) = kdfCk(ck)
            saltate[chiaveSaltata(dhr!!, nr)] = mk
            ck = nuova
            nr++
        }
        ckr = ck
        // Mai piu' di 2*MAX_SALTATI chiavi in memoria: le piu' vecchie si buttano.
        while (saltate.size > 2 * ProtocolloV2.MAX_SALTATI) saltate.remove(saltate.keys.first())
    }

    private fun passoDh(dh: ByteArray) {
        pn = ns; ns = 0; nr = 0
        dhr = dh
        kdfRk(rk, p.x25519SharedSecret(dhsPrivata, dh)).let { (r, c) -> rk = r; ckr = c }
        dhsPrivata = nuovaChiave()
        kdfRk(rk, p.x25519SharedSecret(dhsPrivata, dh)).let { (r, c) -> rk = r; cks = c }
    }

    private fun kdfRk(rk: ByteArray, dh: ByteArray): Pair<ByteArray, ByteArray> {
        val out = ProtocolloV2.hkdf(p, dh, rk, ProtocolloV2.INFO_RATCHET, 64)
        return out.copyOfRange(0, 32) to out.copyOfRange(32, 64)
    }

    private fun kdfCk(ck: ByteArray): Pair<ByteArray, ByteArray> =
        p.hmacSha256(ck, byteArrayOf(2)) to p.hmacSha256(ck, byteArrayOf(1))

    private fun chiaviMessaggio(mk: ByteArray): Pair<ByteArray, ByteArray> {
        val out = ProtocolloV2.hkdf(p, mk, ProtocolloV2.ZERO32, ProtocolloV2.INFO_MESSAGGIO, 44)
        return out.copyOfRange(0, 32) to out.copyOfRange(32, 44)
    }

    private fun copia() = SessioneV2(
        p, ad.copyOf(), rk.copyOf(), dhsPrivata.copyOf(), dhr?.copyOf(), cks?.copyOf(), ckr?.copyOf(),
        ns, nr, pn, LinkedHashMap(saltate), prekeyInAttesa, nuovaChiave,
    )

    private fun adotta(o: SessioneV2) {
        ad = o.ad; rk = o.rk; dhsPrivata = o.dhsPrivata; dhr = o.dhr; cks = o.cks; ckr = o.ckr
        ns = o.ns; nr = o.nr; pn = o.pn
        saltate.clear(); saltate.putAll(o.saltate)
        prekeyInAttesa = o.prekeyInAttesa
    }

    /** Stato serializzato, da salvare cifrato sul dispositivo (mai sul server). */
    fun esporta(): String {
        val b64 = Base64.Default
        return buildJsonObject {
            put("v", 1)
            put("ad", b64.encode(ad))
            put("rk", b64.encode(rk))
            put("dhs", b64.encode(dhsPrivata))
            dhr?.let { put("dhr", b64.encode(it)) }
            cks?.let { put("cks", b64.encode(it)) }
            ckr?.let { put("ckr", b64.encode(it)) }
            put("ns", ns); put("nr", nr); put("pn", pn)
            put("sk", buildJsonArray {
                for ((k, mk) in saltate) add(buildJsonObject { put("i", k); put("mk", b64.encode(mk)) })
            })
            prekeyInAttesa?.let { x ->
                put("x", buildJsonObject {
                    put("ik", b64.encode(x.identita)); put("ek", b64.encode(x.effimera))
                    put("spk", x.spkId); x.opkId?.let { put("opk", it) }
                })
            }
        }.toString()
    }

    companion object {
        /** Chi avvia la sessione, subito dopo X3DH. */
        fun iniziatore(
            p: PrimitiveV2,
            segreto: ByteArray,
            datiAssociati: ByteArray,
            spkAltro: ByteArray,
            primaChiaveRatchet: ByteArray,
            prekey: DatiPrekey,
            nuovaChiave: () -> ByteArray = p::x25519PrivateKey,
        ): SessioneV2 {
            val s = SessioneV2(
                p, datiAssociati, segreto, primaChiaveRatchet, spkAltro, null, null,
                0, 0, 0, LinkedHashMap(), prekey, nuovaChiave,
            )
            s.kdfRk(segreto, p.x25519SharedSecret(primaChiaveRatchet, spkAltro)).let { (r, c) -> s.rk = r; s.cks = c }
            return s
        }

        /** Chi riceve il primo messaggio: parte dalla propria prekey firmata. */
        fun risponditore(
            p: PrimitiveV2,
            segreto: ByteArray,
            datiAssociati: ByteArray,
            spkPrivata: ByteArray,
            nuovaChiave: () -> ByteArray = p::x25519PrivateKey,
        ): SessioneV2 = SessioneV2(
            p, datiAssociati, segreto, spkPrivata, null, null, null,
            0, 0, 0, LinkedHashMap(), null, nuovaChiave,
        )

        fun importa(p: PrimitiveV2, json: String, nuovaChiave: () -> ByteArray = p::x25519PrivateKey): SessioneV2 {
            val b64 = Base64.Default
            val o = Json.parseToJsonElement(json).jsonObject
            fun b(n: String) = o[n]?.jsonPrimitive?.contentOrNull?.let { b64.decode(it) }
            val saltate = LinkedHashMap<String, ByteArray>()
            o["sk"]?.jsonArray?.forEach { e ->
                val k = e.jsonObject
                saltate[k.getValue("i").jsonPrimitive.content] = b64.decode(k.getValue("mk").jsonPrimitive.content)
            }
            val x = (o["x"] as? JsonObject)?.let {
                DatiPrekey(
                    b64.decode(it.getValue("ik").jsonPrimitive.content),
                    b64.decode(it.getValue("ek").jsonPrimitive.content),
                    it.getValue("spk").jsonPrimitive.content.toLong(),
                    it["opk"]?.jsonPrimitive?.intOrNull?.toLong(),
                )
            }
            return SessioneV2(
                p, b("ad")!!, b("rk")!!, b("dhs")!!, b("dhr"), b("cks"), b("ckr"),
                o.getValue("ns").jsonPrimitive.content.toLong(),
                o.getValue("nr").jsonPrimitive.content.toLong(),
                o.getValue("pn").jsonPrimitive.content.toLong(),
                saltate, x, nuovaChiave,
            )
        }

        internal fun intestazione(dh: ByteArray, pn: Long, n: Long): ByteArray = dh + u32(pn) + u32(n)

        private fun chiaveSaltata(dh: ByteArray, n: Long) = Base64.Default.encode(dh) + ":" + n
    }
}

// ── Byte ────────────────────────────────────────────────────────────────

internal fun u32(n: Long): ByteArray {
    require(n in 0..0xFFFFFFFFL)
    return byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
}

internal fun leggiU32(b: ByteArray, da: Int): Long =
    ((b[da].toLong() and 0xFF) shl 24) or ((b[da + 1].toLong() and 0xFF) shl 16) or
        ((b[da + 2].toLong() and 0xFF) shl 8) or (b[da + 3].toLong() and 0xFF)

internal fun lp(b: ByteArray): ByteArray {
    require(b.size <= 0xFFFF)
    return byteArrayOf((b.size ushr 8).toByte(), b.size.toByte()) + b
}
