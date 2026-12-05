package com.example.central.security.v2

import kotlin.io.encoding.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Ripercorre testvectors/e2e-v2-vectors.json con le primitive di una
 * piattaforma e restituisce l'elenco delle differenze (vuoto = tutto torna).
 *
 * Sta nel codice comune e non nei test perche' la chiamano tre suite:
 * JVM (shared/src/jvmTest), Android con Tink (app/src/test) e iPhone con
 * CryptoKit (iosApp/iosAppTests). Il protocollo e' questo stesso codice
 * Kotlin ovunque: cambiano solo le primitive, ed e' quello che si verifica.
 *
 * [firmaDeterministica]: CryptoKit firma Ed25519 con un nonce casuale, quindi
 * su iPhone la firma non si confronta byte per byte; si verifica quella dei
 * vettori e una firma nuova.
 */
object VerificaVettoriV2 {

    fun verifica(p: PrimitiveV2, json: String, firmaDeterministica: Boolean = true): List<String> {
        val errori = mutableListOf<String>()
        fun controlla(cosa: String, ok: Boolean) { if (!ok) errori += cosa }
        fun uguali(cosa: String, atteso: ByteArray, ottenuto: ByteArray) =
            controlla("$cosa: atteso ${hex(atteso)}, ottenuto ${hex(ottenuto)}", atteso.contentEquals(ottenuto))

        val v = Json.parseToJsonElement(json).jsonObject
        val b64 = Base64.Default
        fun JsonObject.s(n: String) = getValue(n).jsonPrimitive.content
        fun JsonObject.h(n: String) = daHex(s(n))
        fun JsonObject.b(n: String) = b64.decode(s(n))

        // Costanti
        val c = v.getValue("constants").jsonObject
        controlla("prefisso busta", c.s("envelope_prefix") == ProtocolloV2.PREFISSO_BUSTA)
        controlla("marcatore iv", c.s("iv_marker") == ProtocolloV2.MARCATORE_IV)
        controlla("max saltati", c.getValue("max_skip").jsonPrimitive.int == ProtocolloV2.MAX_SALTATI)

        // Chiave di firma e firma della prekey
        val f = v.getValue("identity_signing").jsonObject
        val idPriv = f.h("identity_private_hex")
        uguali("seme di firma", f.h("signing_seed_hex"), ProtocolloV2.semeFirma(p, idPriv))
        uguali("firma pubblica", f.b("signing_public_b64"), ProtocolloV2.firmaPubblica(p, idPriv))
        val spkId = f.getValue("spk_id").jsonPrimitive.content.toLong()
        val spkPub = f.b("spk_public_b64")
        controlla("firma della prekey dei vettori", ProtocolloV2.verificaPrekey(p, f.b("signing_public_b64"), spkId, spkPub, f.b("spk_signature_b64")))
        val nuovaFirma = ProtocolloV2.firmaPrekey(p, idPriv, spkId, spkPub)
        controlla("firma nuova verificata", ProtocolloV2.verificaPrekey(p, f.b("signing_public_b64"), spkId, spkPub, nuovaFirma))
        controlla("firma su altra prekey rifiutata", !ProtocolloV2.verificaPrekey(p, f.b("signing_public_b64"), spkId + 1, spkPub, nuovaFirma))
        if (firmaDeterministica) uguali("firma della prekey", f.b("spk_signature_b64"), nuovaFirma)

        // X3DH
        val x = v.getValue("x3dh").jsonObject
        val ikA = x.h("alice_identity_private_hex")
        val ekA = x.h("alice_ephemeral_private_hex")
        val ikB = x.h("bob_identity_private_hex")
        val spkB = x.h("bob_spk_private_hex")
        val opkB = x.h("bob_opk_private_hex")
        uguali("pubblica identita' Alice", x.b("alice_identity_public_b64"), p.x25519PublicKey(ikA))
        uguali("pubblica effimera Alice", x.b("alice_ephemeral_public_b64"), p.x25519PublicKey(ekA))
        val (skA, parti) = ProtocolloV2.x3dhIniziatore(p, ikA, ekA, p.x25519PublicKey(ikB), p.x25519PublicKey(spkB), p.x25519PublicKey(opkB))
        val dhAttesi = x.getValue("dh_outputs_hex").jsonArray.map { daHex(it.jsonPrimitive.content) }
        controlla("numero di DH", dhAttesi.size == parti.size)
        dhAttesi.zip(parti).forEachIndexed { i, (a, o) -> uguali("DH${i + 1}", a, o) }
        uguali("segreto X3DH (Alice)", x.h("shared_key_hex"), skA)
        uguali("segreto X3DH (Bob)", x.h("shared_key_hex"),
            ProtocolloV2.x3dhRisponditore(p, ikB, spkB, opkB, p.x25519PublicKey(ikA), p.x25519PublicKey(ekA)))
        uguali("segreto X3DH senza prekey monouso", x.h("shared_key_without_opk_hex"),
            ProtocolloV2.x3dhIniziatore(p, ikA, ekA, p.x25519PublicKey(ikB), p.x25519PublicKey(spkB), null).first)
        val devA = x.s("alice_device")
        val devB = x.s("bob_device")
        val ad = ProtocolloV2.datiAssociati(p.x25519PublicKey(ikA), p.x25519PublicKey(ikB), devA, devB)
        uguali("dati associati", x.h("associated_data_hex"), ad)

        // Ratchet: stesso copione di genera_vettori_v2.py
        val r = v.getValue("ratchet").jsonObject
        val chiaviAlice = r.getValue("alice_ratchet_privates_hex").jsonArray.map { daHex(it.jsonPrimitive.content) }.toMutableList()
        val chiaviBob = r.getValue("bob_ratchet_privates_hex").jsonArray.map { daHex(it.jsonPrimitive.content) }.toMutableList()
        val messaggi = r.getValue("messages").jsonArray.associate { it.jsonObject.s("name") to it.jsonObject }
        val prekey = DatiPrekey(p.x25519PublicKey(ikA), p.x25519PublicKey(ekA), 7, 42)
        val alice = SessioneV2.iniziatore(p, skA, ad, p.x25519PublicKey(spkB), chiaviAlice.removeAt(0), prekey) { chiaviAlice.removeAt(0) }
        val bob = SessioneV2.risponditore(p, skA, ad, spkB) { chiaviBob.removeAt(0) }

        fun invia(s: SessioneV2, nome: String, mittente: String, destinatario: String) {
            val m = messaggi[nome] ?: run { errori += "manca $nome"; return }
            val testo = m.s("plaintext_utf8").encodeToByteArray()
            controlla("$nome: tipo", s.tipo == m.getValue("type").jsonPrimitive.int)
            val cif = s.cifra(testo)
            uguali("$nome: intestazione", m.h("header_hex"), cif.intestazione)
            uguali("$nome: chiave del messaggio", m.h("message_key_hex"), cif.chiaveMessaggio)
            uguali("$nome: cifrato", m.b("ciphertext_b64"), cif.cifrato)
            val busta = BustaV2(mittente, listOf(VoceBusta(destinatario, s.tipo, cif.intestazione, cif.cifrato, s.prekeyInAttesa)))
            controlla("$nome: busta", busta.codifica() == m.s("envelope"))
            val letta = BustaV2.decodifica(m.s("envelope"))
            controlla("$nome: busta riletta", letta.codifica() == m.s("envelope") && letta.voce(destinatario) != null)
        }

        fun ricevi(s: SessioneV2, nome: String) {
            val m = messaggi[nome] ?: run { errori += "manca $nome"; return }
            try {
                val (testo, mk) = s.decifra(m.h("header_hex"), m.b("ciphertext_b64"))
                controlla("$nome: testo ricevuto", testo.decodeToString() == m.s("plaintext_utf8"))
                uguali("$nome: chiave ricevuta", m.h("message_key_hex"), mk)
            } catch (e: Exception) {
                errori += "$nome: non decifrato (${e.message})"
            }
        }

        try {
            invia(alice, "a1_primo_prekey", devA, devB)
            invia(alice, "a2_ancora_prekey", devA, devB)
            ricevi(bob, "a1_primo_prekey"); ricevi(bob, "a2_ancora_prekey")
            invia(bob, "b1_risposta", devB, devA)
            invia(bob, "b2_con_media", devB, devA)
            ricevi(alice, "b1_risposta"); ricevi(alice, "b2_con_media")
            invia(alice, "a3_dopo_risposta_normale", devA, devB)
            ricevi(bob, "a3_dopo_risposta_normale")
            invia(bob, "b3_consegnato_dopo", devB, devA)
            invia(bob, "b4_consegnato_prima", devB, devA)
            ricevi(alice, "b4_consegnato_prima"); ricevi(alice, "b3_consegnato_dopo")
            invia(alice, "a4_vuoto", devA, devB)
            ricevi(bob, "a4_vuoto")
        } catch (e: Exception) {
            errori += "copione interrotto: ${e.message}"
        }

        // Contenuto interno del media
        messaggi["b2_con_media"]?.let { m ->
            val atteso = m.s("plaintext_utf8")
            controlla("contenuto interno del media", ProtocolloV2.contenutoInterno("", ByteArray(32) { 0x77 }).decodeToString() == atteso)
            val (testo, k) = ProtocolloV2.leggiContenutoInterno(atteso.encodeToByteArray())
            controlla("contenuto interno riletto", testo == "" && k?.contentEquals(ByteArray(32) { 0x77 }) == true)
        }

        // Stato esportato e reimportato: identico.
        controlla("esporta/importa", SessioneV2.importa(p, bob.esporta()).esporta() == bob.esporta())

        // Manomissioni: rifiutate, e lo stato non cambia.
        for (t in v.getValue("tamper_must_fail").jsonArray.map { it.jsonObject }) {
            val nome = t.s("name")
            val bersaglio = if (t.s("receiver_device") == devB) bob else SessioneV2.importa(
                p,
                bob.esporta().replace(
                    b64.encode(ad),
                    b64.encode(ProtocolloV2.datiAssociati(p.x25519PublicKey(ikA), p.x25519PublicKey(ikB), devA, t.s("receiver_device"))),
                ),
            )
            val prima = bersaglio.esporta()
            val rifiutato = try {
                bersaglio.decifra(t.h("header_hex"), t.b("ciphertext_b64")); false
            } catch (e: ErroreDecifraturaV2) {
                true
            }
            controlla("$nome: manomissione accettata", rifiutato)
            controlla("$nome: stato cambiato dopo il rifiuto", bersaglio.esporta() == prima)
        }
        return errori
    }

    private fun daHex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun hex(b: ByteArray): String = b.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
}
