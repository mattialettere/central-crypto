package com.example.central.security.v2

import com.example.central.security.JvmPrimitives
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * Il protocollo v2 del codice comune (lo stesso di Android e iPhone) contro
 * i vettori di testvectors/e2e-v2-vectors.json, piu' qualche caso che i
 * vettori non coprono.
 */
class ProtocolloV2Test {

    private val p = PortablePrimitiveV2(JvmPrimitives, JvmEd25519)

    @Test
    fun vettoriV2() {
        val errori = VerificaVettoriV2.verifica(p, leggi(), firmaDeterministica = true)
        assertEquals(emptyList(), errori, errori.joinToString("\n"))
    }

    /** Due sessioni con chiavi casuali: conversazione lunga, a raffiche, fuori ordine. */
    @Test
    fun conversazioneCasuale() {
        val (alice, bob) = coppia()
        repeat(5) { giro ->
            val daAlice = (0 until 7).map { alice.cifra("A$giro-$it".encodeToByteArray()) }
            for (c in daAlice.reversed()) bob.decifra(c.intestazione, c.cifrato)
            val daBob = (0 until 3).map { bob.cifra("B$giro-$it".encodeToByteArray()) }
            for (c in daBob.shuffled()) alice.decifra(c.intestazione, c.cifrato)
        }
        // Dopo una risposta i messaggi non sono piu' di tipo prekey.
        assertEquals(ProtocolloV2.TIPO_NORMALE, alice.tipo)
        assertNull(alice.prekeyInAttesa)
    }

    @Test
    fun messaggioRipetutoRifiutato() {
        val (alice, bob) = coppia()
        val c = alice.cifra("una volta".encodeToByteArray())
        assertContentEquals("una volta".encodeToByteArray(), bob.decifra(c.intestazione, c.cifrato).first)
        // La chiave e' stata cancellata: lo stesso messaggio non si riapre.
        assertFailsWith<ErroreDecifraturaV2> { bob.decifra(c.intestazione, c.cifrato) }
    }

    @Test
    fun troppiMessaggiSaltatiRifiutati() {
        val (alice, bob) = coppia()
        var ultimo: SessioneV2.Cifrato? = null
        repeat(ProtocolloV2.MAX_SALTATI + 2) { ultimo = alice.cifra(byteArrayOf(it.toByte())) }
        val prima = bob.esporta()
        assertFailsWith<ErroreDecifraturaV2> { bob.decifra(ultimo!!.intestazione, ultimo!!.cifrato) }
        assertEquals(prima, bob.esporta())
    }

    @Test
    fun bustaConPrekeyMonousoAssente() {
        val x = DatiPrekey(ByteArray(32) { 1 }, ByteArray(32) { 2 }, 9, null)
        val b = BustaV2("dev-a", listOf(VoceBusta("dev-b", 1, ByteArray(40), ByteArray(20), x)))
        val letta = BustaV2.decodifica(b.codifica())
        assertNull(letta.voce("dev-b")!!.prekey!!.opkId)
        assertEquals(b.codifica(), letta.codifica())
        assertEquals(true, ProtocolloV2.eV2("v2", b.codifica()))
        assertEquals(false, ProtocolloV2.eV2("AAAAAAAAAAAAAAAA", b.codifica()))
    }

    private fun coppia(): Pair<SessioneV2, SessioneV2> {
        val ikA = p.x25519PrivateKey(); val ikB = p.x25519PrivateKey()
        val spkB = p.x25519PrivateKey(); val opkB = p.x25519PrivateKey(); val ekA = p.x25519PrivateKey()
        val (sk, _) = ProtocolloV2.x3dhIniziatore(p, ikA, ekA, p.x25519PublicKey(ikB), p.x25519PublicKey(spkB), p.x25519PublicKey(opkB))
        val skB = ProtocolloV2.x3dhRisponditore(p, ikB, spkB, opkB, p.x25519PublicKey(ikA), p.x25519PublicKey(ekA))
        assertContentEquals(sk, skB)
        val ad = ProtocolloV2.datiAssociati(p.x25519PublicKey(ikA), p.x25519PublicKey(ikB), "a1", "b1")
        val alice = SessioneV2.iniziatore(p, sk, ad, p.x25519PublicKey(spkB), p.x25519PrivateKey(),
            DatiPrekey(p.x25519PublicKey(ikA), p.x25519PublicKey(ekA), 1, 2))
        val bob = SessioneV2.risponditore(p, skB, ad, spkB)
        return alice to bob
    }

    private fun leggi(): String {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            val f = File(dir, "testvectors/e2e-v2-vectors.json")
            if (f.isFile) return f.readText()
            dir = dir.parentFile
        }
        error("testvectors/e2e-v2-vectors.json non trovato sopra ${System.getProperty("user.dir")}")
    }
}
