package com.example.central.data.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

// Protocollo E2E v2 (forward secrecy): endpoint /e2e/v2 del backend.
// Specifica: docs/forward-secrecy-v2.md (§12).

@Serializable
data class E2eV2SignedPrekey(
    val id: Long,
    val public: String,
    val signature: String,
)

@Serializable
data class E2eV2OneTimePrekey(
    val id: Long,
    val public: String,
)

@Serializable
data class E2eV2PublishRequest(
    @SerialName("identity_public") val identityPublic: String,
    @SerialName("signing_public") val signingPublic: String,
    @SerialName("signed_prekey") val signedPrekey: E2eV2SignedPrekey,
    @SerialName("one_time_prekeys") val oneTimePrekeys: List<E2eV2OneTimePrekey> = emptyList(),
    /** Le monouso gia' sul server vanno cancellate (l'app ne ha perso le private). */
    @SerialName("replace_one_time_prekeys") val replaceOneTimePrekeys: Boolean = false,
    /**
     * Questo dispositivo sa aprire i file v2 (chiave nel campo "k"). Il
     * server manda il via libera `media` solo se ce l'hanno tutti i
     * dispositivi: le build v2 precedenti non lo dichiarano e ricevono v1.
     */
    val media: Boolean = true,
    /**
     * Questo dispositivo apre i v2 dei gruppi (campo "g" nel contenuto) e
     * sa fare le riconsegne nei gruppi. Un gruppo passa al v2 solo se ce
     * l'hanno tutti i dispositivi di tutti i membri.
     */
    val groups: Boolean = true,
)

@Serializable
data class E2eV2AddPrekeysRequest(
    @SerialName("one_time_prekeys") val oneTimePrekeys: List<E2eV2OneTimePrekey>,
)

@Serializable
data class E2eV2Count(
    @SerialName("one_time_prekeys") val oneTimePrekeys: Int = 0,
)

@Serializable
data class E2eV2Status(
    val published: Boolean = false,
    @SerialName("spk_id") val spkId: Long? = null,
    @SerialName("one_time_prekeys") val oneTimePrekeys: Int = 0,
    val enabled: Boolean = false,
    /** Il server sa che questo dispositivo apre i file v2. Assente (server vecchio) = non serve ripubblicare. */
    val media: Boolean = true,
    /** Il server sa che questo dispositivo apre i v2 dei gruppi. Assente (server vecchio) = non serve ripubblicare. */
    val groups: Boolean = true,
)

@Serializable
data class E2eV2BundleDevice(
    @SerialName("device_id") val deviceId: String,
    @SerialName("signed_prekey") val signedPrekey: E2eV2SignedPrekey,
    @SerialName("one_time_prekey") val oneTimePrekey: E2eV2OneTimePrekey? = null,
    /** Il dispositivo ha perso la sessione con il nostro: rifare l'avvio. */
    val reset: Boolean = false,
)

@Serializable
data class E2eV2SessionResetRequest(
    @SerialName("device_id") val deviceId: String,
    /** Messaggi di quel dispositivo che questo non ha aperto: da riconsegnare. */
    @SerialName("message_ids") val messageIds: List<String> = emptyList(),
    /** Erano gia' riconsegne v2 non aperte: rimandarle con la chiave v1. */
    val fallback: Boolean = false,
)

/** Un messaggio scritto da questo dispositivo che un altro non ha aperto. */
@Serializable
data class E2eV2RedeliveryAsk(
    @SerialName("device_id") val deviceId: String,
    @SerialName("user_id") val userId: String,
    @SerialName("message_id") val messageId: String,
    @SerialName("chat_id") val chatId: String,
    val fallback: Boolean = false,
)

@Serializable
data class E2eV2RedeliveryPost(
    @SerialName("message_id") val messageId: String,
    @SerialName("device_id") val deviceId: String,
    /** Null: il testo non c'e' piu', la richiesta si chiude. */
    val content: String? = null,
    val iv: String? = null,
)

/** Un messaggio riconsegnato a questo dispositivo. */
@Serializable
data class E2eV2Redelivery(
    val id: Long,
    @SerialName("message_id") val messageId: String,
    @SerialName("chat_id") val chatId: String,
    @SerialName("sender_id") val senderId: String,
    val content: String,
    val iv: String,
)

@Serializable
data class E2eV2AckRequest(val ids: List<Long>)

@Serializable
data class E2eV2Bundle(
    @SerialName("user_id") val userId: String,
    @SerialName("identity_public") val identityPublic: String? = null,
    @SerialName("signing_public") val signingPublic: String? = null,
    val enabled: Boolean = false,
    val complete: Boolean = false,
    val devices: List<E2eV2BundleDevice> = emptyList(),
    /**
     * Posizione, sondaggi, file, foto, video e vocali in v2
     * (E2E_V2_MEDIA sul server). Assente su un server vecchio: false,
     * quei contenuti restano v1.
     */
    val media: Boolean = false,
)

// ── Trasferimento dello storico (spec par. 10) ─────────────────────────

@Serializable
data class E2eV2LinkAsk(val nonce: String)

/** Richiesta di un altro dispositivo dell'account, da approvare o rifiutare. */
@Serializable
data class E2eV2LinkRequest(
    val id: Long,
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_name") val deviceName: String? = null,
    val platform: String? = null,
    val nonce: String,
)

@Serializable
data class E2eV2LinkArchive(
    @SerialName("key_envelope") val keyEnvelope: String,
    val archive: String,
)

/** Stato della richiesta di questo dispositivo: none, pending, declined, approved. */
@Serializable
data class E2eV2MyLink(
    val status: String = "none",
    val id: Long? = null,
    @SerialName("key_envelope") val keyEnvelope: String? = null,
    val archive: String? = null,
)

/** Un pezzo del backup cifrato della cronologia v2 (base64 di iv || ciphertext). */
@Serializable
data class E2eV2HistoryChunk(val blob: String)

@Serializable
data class E2eV2HistoryItem(val id: Long, val blob: String)

@Serializable
data class E2eV2HistoryPage(
    val items: List<E2eV2HistoryItem> = emptyList(),
    /** Per la pagina dopo; null = finito. */
    @SerialName("next_after") val nextAfter: Long? = null,
)

/** Un membro nel pacchetto di gruppo: identita', firma e dispositivi. */
@Serializable
data class E2eV2GroupMember(
    @SerialName("user_id") val userId: String,
    @SerialName("identity_public") val identityPublic: String? = null,
    @SerialName("signing_public") val signingPublic: String? = null,
    val devices: List<E2eV2BundleDevice> = emptyList(),
)

/**
 * Chiavi di tutti i dispositivi dei membri di un gruppo (spec par. 13).
 * `complete` false: il gruppo resta v1 (qualcuno non ha una build che
 * apre i v2 dei gruppi, interruttore E2E_V2_GRUPPI spento, troppi
 * dispositivi). Assente su un server vecchio: niente v2.
 */
@Serializable
data class E2eV2GroupBundle(
    @SerialName("chat_id") val chatId: String,
    val enabled: Boolean = false,
    val complete: Boolean = false,
    val media: Boolean = false,
    val members: List<E2eV2GroupMember> = emptyList(),
)
