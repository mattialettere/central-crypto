package com.example.central.security.v2

import com.example.central.data.model.E2eV2AddPrekeysRequest
import com.example.central.data.model.E2eV2Bundle
import com.example.central.data.model.E2eV2BundleDevice
import com.example.central.data.model.E2eV2Count
import com.example.central.data.model.E2eV2GroupBundle
import com.example.central.data.model.E2eV2GroupMember
import com.example.central.data.model.E2eV2OneTimePrekey
import com.example.central.data.model.E2eV2PublishRequest
import com.example.central.data.model.E2eV2SignedPrekey
import com.example.central.data.model.E2eV2Status
import com.example.central.security.JvmPrimitives
import com.example.central.security.KeyVault
import com.example.central.util.KeyBackupPayload
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking

/**
 * [GestoreE2eV2] con un server finto che si comporta come /e2e/v2 del
 * backend (complete, enabled, prekey monouso consumate) e piu' dispositivi
 * con il proprio archivio.
 */
class GestoreE2eV2Test {

    private val p = PortablePrimitiveV2(JvmPrimitives, JvmEd25519)
    private val b64 = Base64.Default

    /** Archivio di un dispositivo; la chiave d'identita' e' dell'account. */
    private class Archivio(private val identita: Map<String, ByteArray>) : KeyVault {
        val v2 = HashMap<String, String>()
        override fun hasLocalPrivateKey(userId: String) = userId in identita
        override fun getOrCreatePrivateKey(userId: String) = identita.getValue(userId)
        override fun impronta(privateKey: ByteArray) = ""
        override fun improntaLocale(userId: String): String? = null
        override fun requirePrivateKey(userId: String) = identita.getValue(userId)
        override fun getPublicKeyBase64(userId: String): String = error("non serve")
        override fun deriveSharedSecret(userId: String, theirPublicKeyBase64: String): ByteArray = error("non serve")
        override fun createEncryptedBackup(userId: String, passphrase: String): KeyBackupPayload = error("non serve")
        override fun restoreFromEncryptedBackup(userId: String, passphrase: String, backup: KeyBackupPayload) = Unit
        override fun generateGroupKey(): ByteArray = error("non serve")
        override fun byteCasuali(quanti: Int): ByteArray = error("non serve")
        override fun saveGroupKey(chatId: String, version: Int, key: ByteArray) = Unit
        override fun getGroupKey(chatId: String, version: Int): ByteArray? = null
        override fun hasGroupKey(chatId: String, version: Int) = false
        override fun highestGroupKeyVersion(chatId: String) = 0
        override fun clearGroupKeys(chatId: String) = Unit
        override fun clearAll() = Unit
        override val supportaV2 get() = true
        override fun leggiV2(nome: String) = v2[nome]
        override fun scriviV2(nome: String, valore: String?) {
            if (valore == null) v2.remove(nome) else v2[nome] = valore
        }
        override fun nomiV2(prefisso: String) = v2.keys.filter { it.startsWith(prefisso) }.toSet()
    }

    /** Il backend, ridotto a cio' che conta per il protocollo. */
    private inner class Server {
        var abilitato = true
        var media = true
        var gruppiAttivi = true
        val gruppi = HashMap<String, MutableList<String>>()      // chat -> membri
        val identita = HashMap<String, String>()            // utente -> chiave pubblica
        val dispositivi = HashMap<String, MutableList<String>>() // utente -> dispositivi attivi
        val chiavi = HashMap<String, E2eV2PublishRequest>() // dispositivo -> chiavi pubblicate
        val monouso = HashMap<String, ArrayDeque<E2eV2OneTimePrekey>>()
        val ripristini = HashSet<Pair<String, String>>()        // (chi chiede, a chi)
        val riconsegne = ArrayList<Triple<String, String, Pair<List<String>, Boolean>>>() // (chi, a chi, (id, v1))

        fun per(utente: String, dispositivo: String) = object : ServerE2eV2 {
            override suspend fun pubblica(r: E2eV2PublishRequest): E2eV2Count {
                check(r.identityPublic == identita[utente])
                check(ProtocolloV2.verificaPrekey(p, b64.decode(r.signingPublic), r.signedPrekey.id,
                    b64.decode(r.signedPrekey.public), b64.decode(r.signedPrekey.signature)))
                chiavi[dispositivo] = r.copy(oneTimePrekeys = emptyList())
                if (r.replaceOneTimePrekeys) monouso.remove(dispositivo)
                monouso.getOrPut(dispositivo) { ArrayDeque() }.addAll(r.oneTimePrekeys)
                return E2eV2Count(monouso.getValue(dispositivo).size)
            }

            override suspend fun aggiungi(r: E2eV2AddPrekeysRequest): E2eV2Count {
                monouso.getOrPut(dispositivo) { ArrayDeque() }.addAll(r.oneTimePrekeys)
                return E2eV2Count(monouso.getValue(dispositivo).size)
            }

            override suspend fun stato(): E2eV2Status {
                val k = chiavi[dispositivo]
                return E2eV2Status(k != null, k?.signedPrekey?.id, monouso[dispositivo]?.size ?: 0, abilitato, k?.media ?: true, k?.groups ?: true)
            }

            @Suppress("PARAMETER_NAME_CHANGED_ON_OVERRIDE")
            override suspend fun chiediRipristino(altro: String, messaggi: List<String>, fallback: Boolean) {
                ripristini += dispositivo to altro
                if (messaggi.isNotEmpty()) riconsegne += Triple(dispositivo, altro, messaggi to fallback)
            }

            override suspend fun pacchetto(userId: String, conosciuti: List<String>): E2eV2Bundle {
                val attivi = dispositivi.getValue(userId)
                val completo = attivi.all { it in chiavi }
                val lista = attivi.filter { it != dispositivo && it in chiavi }.map { d ->
                    val k = chiavi.getValue(d)
                    val reset = ripristini.remove(d to dispositivo)
                    val opk = if (d in conosciuti && !reset) null else monouso[d]?.removeFirstOrNull()
                    E2eV2BundleDevice(d, k.signedPrekey, opk, reset)
                }
                return E2eV2Bundle(
                    userId, identita[userId], chiavi[attivi.firstOrNull { it in chiavi }]?.signingPublic,
                    abilitato, completo, lista, media && attivi.filter { it in chiavi }.all { chiavi.getValue(it).media },
                )
            }

            override suspend fun pacchettoGruppo(chatId: String, conosciuti: List<String>): E2eV2GroupBundle {
                val membri = gruppi.getValue(chatId).sorted()
                check(utente in membri)
                val tutti = membri.flatMap { dispositivi.getValue(it) }
                val completo = gruppiAttivi && tutti.all { it in chiavi && chiavi.getValue(it).groups }
                if (!completo) return E2eV2GroupBundle(chatId, abilitato, false)
                val lista = membri.map { u ->
                    val b = pacchetto(u, conosciuti)
                    E2eV2GroupMember(u, b.identityPublic, b.signingPublic, b.devices)
                }
                return E2eV2GroupBundle(chatId, abilitato, true, media && tutti.all { chiavi.getValue(it).media }, lista)
            }
        }
    }

    private val server = Server()
    private var ora = 1_000_000_000_000L
    private val privata = HashMap<String, ByteArray>()

    private inner class Dispositivo(val utente: String, val id: String) {
        val archivio = Archivio(privata)
        var gestore = nuovo()
        fun nuovo() = GestoreE2eV2(p, archivio, server.per(utente, id), { id }, { ora })
        suspend fun prepara() = gestore.preparaChiavi(utente, forza = true)
        suspend fun scrivi(a: String, testo: String) = gestore.sigilla(utente, a, server.identita.getValue(a), testo)
        suspend fun leggi(da: String, busta: String, idMsg: String? = null) =
            gestore.apri(utente, idMsg, da, server.identita[da], busta)
        suspend fun scriviGruppo(chat: String, testo: String) = gestore.sigillaGruppo(utente, chat, testo)
        suspend fun leggiIn(chat: String, gruppo: Boolean?, da: String, busta: String, idMsg: String? = null) =
            gestore.apri(utente, idMsg, da, server.identita[da], busta, contesto = ContestoChat(chat, gruppo))
    }

    private fun account(utente: String, vararg dispositivi: String): List<Dispositivo> {
        val k = p.x25519PrivateKey()
        privata[utente] = k
        server.identita[utente] = b64.encode(p.x25519PublicKey(k))
        server.dispositivi[utente] = dispositivi.toMutableList()
        return dispositivi.map { Dispositivo(utente, it) }
    }

    @Test
    fun conversazioneFraPiuDispositivi() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob1, bob2) = account("bob", "b1", "b2")
        listOf(alice, bob1, bob2).forEach { it.prepara() }

        val m1 = assertNotNull(alice.scrivi("bob", "ciao Bob"))
        assertEquals("ciao Bob", bob1.leggi("alice", m1, "m1"))
        assertEquals("ciao Bob", bob2.leggi("alice", m1, "m1"))
        // L'eco del proprio messaggio: il testo e' quello ricordato all'invio.
        assertEquals("ciao Bob", alice.leggi("alice", m1, "m1"))

        val m2 = assertNotNull(bob1.scrivi("alice", "ciao Alice"))
        assertEquals("ciao Alice", alice.leggi("bob", m2, "m2"))
        // La copia per l'altro dispositivo di Bob.
        assertEquals("ciao Alice", bob2.leggi("bob", m2, "m2"))

        // Botta e risposta: ogni giro cambia chiavi.
        repeat(5) { i ->
            val a = assertNotNull(alice.scrivi("bob", "a$i"))
            assertEquals("a$i", bob2.leggi("alice", a))
            assertEquals("a$i", bob1.leggi("alice", a))
            val b = assertNotNull(bob2.scrivi("alice", "b$i"))
            assertEquals("b$i", alice.leggi("bob", b))
            assertEquals("b$i", bob1.leggi("bob", b))
        }
    }

    @Test
    fun fileConChiavePropria() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob1, bob2) = account("bob", "b1", "b2")
        listOf(alice, bob1, bob2).forEach { it.prepara() }
        assertTrue(alice.gestore.mediaPossibili("alice", "bob", server.identita.getValue("bob")))

        // Foto: nessun contenuto, solo la chiave del file.
        val k = alice.gestore.chiaveFile()
        val foto = assertNotNull(alice.gestore.sigilla("alice", "bob", server.identita.getValue("bob"), "", true, k))
        for (d in listOf(bob1, bob2, alice)) {
            val (resto, chiave) = ProtocolloV2.separaChiaveMedia(d.leggi("alice", foto, "f"))
            assertEquals("", resto)
            assertTrue(k.contentEquals(chiave))
        }

        // File: il JSON del file resta, la chiave si aggiunge in locale.
        val k2 = alice.gestore.chiaveFile()
        val json = """{"fileName":"a.pdf","file_size":3,"mime_type":"application/pdf"}"""
        val file = assertNotNull(alice.gestore.sigilla("alice", "bob", server.identita.getValue("bob"), json, true, k2))
        val (resto, chiave) = ProtocolloV2.separaChiaveMedia(bob1.leggi("alice", file, "g"))
        assertEquals(json, resto)
        assertTrue(k2.contentEquals(chiave))

        // Un telefono di Bob con la build v2 precedente (non dichiara i
        // media): i file vanno v1, il testo resta v2. Quando si aggiorna e
        // ripubblica, i file tornano v2.
        server.chiavi["b2"] = server.chiavi.getValue("b2").copy(media = false)
        alice.gestore = alice.nuovo()
        assertTrue(!alice.gestore.mediaPossibili("alice", "bob", server.identita.getValue("bob")))
        assertNull(alice.gestore.sigilla("alice", "bob", server.identita.getValue("bob"), "", true, k))
        assertNotNull(alice.scrivi("bob", "testo v2"))
        bob2.gestore = bob2.nuovo(); bob2.prepara()
        assertTrue(server.chiavi.getValue("b2").media)
        alice.gestore = alice.nuovo()
        assertTrue(alice.gestore.mediaPossibili("alice", "bob", server.identita.getValue("bob")))
        // Stesso discorso per un ALTRO telefono di Alice, che riceve la copia.
        server.dispositivi.getValue("alice").add("a9")
        server.chiavi["a9"] = server.chiavi.getValue("b2").copy(media = false, identityPublic = server.identita.getValue("alice"),
            signingPublic = server.chiavi.getValue("a1").signingPublic, signedPrekey = server.chiavi.getValue("a1").signedPrekey)
        alice.gestore = alice.nuovo()
        assertTrue(!alice.gestore.mediaPossibili("alice", "bob", server.identita.getValue("bob")))
        server.dispositivi.getValue("alice").remove("a9"); server.chiavi.remove("a9")

        // Interruttore E2E_V2_MEDIA spento: niente media v2, il testo si'.
        server.media = false
        alice.gestore = alice.nuovo()
        assertTrue(!alice.gestore.mediaPossibili("alice", "bob", server.identita.getValue("bob")))
        assertNull(alice.gestore.sigilla("alice", "bob", server.identita.getValue("bob"), "", true, k))
        assertNotNull(alice.scrivi("bob", "testo sempre v2"))
    }

    @Test
    fun backupDellaCronologia() = runBlocking<Unit> {
        val (vecchio, nuovo) = account("alice", "a1", "a2")
        vecchio.prepara(); nuovo.prepara()
        val dati = """{"v":1,"m":[]}""".encodeToByteArray()
        val blob = assertNotNull(vecchio.gestore.cifraStorico("alice", dati))
        // Stessa identita' (ripristinata con la password): si apre su un altro telefono.
        assertTrue(dati.contentEquals(assertNotNull(nuovo.gestore.decifraStorico("alice", blob))))
        // Alterato o di un'altra identita': non si apre.
        val rovinato = blob.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertNull(nuovo.gestore.decifraStorico("alice", rovinato))
        val (bob) = account("bob", "b1")
        bob.prepara()
        assertNull(bob.gestore.decifraStorico("bob", blob))
        assertNull(nuovo.gestore.decifraStorico("alice", ByteArray(5)))
    }

    @Test
    fun trasferimentoDelloStorico() = runBlocking<Unit> {
        val (vecchio, nuovo) = account("alice", "a1", "a2")
        vecchio.prepara(); nuovo.prepara()
        val nonce = nuovo.gestore.nonceTrasferimento()
        val codice = assertNotNull(nuovo.gestore.mioCodiceTrasferimento("alice", nonce))
        assertEquals(6, codice.length)
        // Il vecchio lo ricalcola dal pacchetto: deve coincidere.
        assertEquals(codice, vecchio.gestore.codiceTrasferimento("alice", "a2", nonce))
        assertNull(vecchio.gestore.codiceTrasferimento("alice", "sconosciuto", nonce))
        assertEquals(1, nuovo.gestore.altriMieiDispositiviV2("alice"))

        val dati = """{"v":1,"m":[]}""".encodeToByteArray()
        val (blob, k) = vecchio.gestore.cifraArchivio(dati)
        val busta = assertNotNull(vecchio.gestore.sigillaPerMioDispositivo("alice", "a2", b64.encode(k)))
        val chiave = b64.decode(assertNotNull(nuovo.gestore.apriDaMioDispositivo("alice", busta)))
        assertTrue(dati.contentEquals(nuovo.gestore.decifraArchivio(blob, chiave)))
    }

    @Test
    fun codiceTrasferimentoSuiVettori() {
        // Riferimento: hashlib in Python (vedi la PR).
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ProtocolloV2.sha256Hex("abc".encodeToByteArray()),
        )
        assertEquals("890847", ProtocolloV2.codiceTrasferimento("dev-nuovo", ByteArray(32) { 7 }, ByteArray(16) { 9 }))
        // Piu' blocchi (lunghezza oltre 64 byte).
        val lungo = ByteArray(200) { it.toByte() }
        assertEquals("1901da1c9f699b48f6b2636e65cbf73abf99d0441ef67f5c540a42f7051dec6f", ProtocolloV2.sha256Hex(lungo))
    }

    @Test
    fun chiaveMediaSoloNeiJson() {
        assertEquals("ciao", ProtocolloV2.separaChiaveMedia("ciao").first)
        assertNull(ProtocolloV2.separaChiaveMedia("ciao").second)
        // Un "k" che non e' una chiave da 32 byte non si tocca.
        assertNull(ProtocolloV2.separaChiaveMedia("""{"k":"abc"}""").second)
        assertEquals("ciao", ProtocolloV2.unisciChiaveMedia("ciao", ByteArray(32)))
        assertEquals("x", ProtocolloV2.unisciChiaveMedia("x", null))
    }

    @Test
    fun unMessaggioSiApreUnaVoltaSola() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        val m = assertNotNull(alice.scrivi("bob", "una volta"))
        assertEquals("una volta", bob.leggi("alice", m, "m"))
        // Stessa esecuzione: dal ricordo.
        assertEquals("una volta", bob.leggi("alice", m, "m"))
        // Dopo un riavvio la chiave non c'e' piu': forward secrecy.
        bob.gestore = bob.nuovo()
        assertNull(bob.leggi("alice", m, "m"))
    }

    @Test
    fun restaV1QuandoNonTuttiPossonoLeggere() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob1, _) = account("bob", "b1", "vecchia-app")
        alice.prepara(); bob1.prepara()
        // Il secondo dispositivo di Bob non ha pubblicato chiavi: niente v2.
        assertNull(alice.scrivi("bob", "x"))

        val (carla) = account("carla", "c1")
        carla.prepara()
        server.abilitato = false
        ora += GestoreE2eV2.PACCHETTO_VALIDO_MS + 1
        assertNull(alice.scrivi("carla", "x"))
        server.abilitato = true
        ora += GestoreE2eV2.PACCHETTO_VALIDO_MS + 1
        assertNotNull(alice.scrivi("carla", "x"))
    }

    @Test
    fun chiaviSostituiteDalServerRifiutate() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        // Identita' diversa da quella che l'app conosce: niente v2.
        assertNull(alice.gestore.sigilla("alice", "bob", b64.encode(p.x25519PublicKey(p.x25519PrivateKey())), "x"))
        // Prima vista la chiave di firma, poi il server ne presenta un'altra.
        assertNotNull(alice.scrivi("bob", "ok"))
        val vera = server.chiavi.getValue("b1")
        server.chiavi["b1"] = vera.copy(signingPublic = b64.encode(JvmEd25519.publicKey(ByteArray(32) { 7 })))
        ora += GestoreE2eV2.PACCHETTO_VALIDO_MS + 1
        assertNull(alice.scrivi("bob", "x"))
    }

    @Test
    fun avvioFalsoConAltraIdentitaRifiutato() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        val (eva) = account("eva", "e1")
        listOf(alice, bob, eva).forEach { it.prepara() }
        // Eva avvia una sessione con Bob, e il server la fa passare per Alice.
        val m = assertNotNull(eva.scrivi("bob", "sono Alice"))
        assertNull(bob.leggi("alice", m))
        assertEquals("sono Alice", bob.leggi("eva", m))
    }

    @Test
    fun manomissioneNonRovinaLaSessione() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        assertEquals("1", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "1"))))
        val b = assertNotNull(bob.scrivi("alice", "2"))
        assertEquals("2", alice.leggi("bob", b))
        val m = assertNotNull(alice.scrivi("bob", "3"))
        val busta = BustaV2.decodifica(m)
        val v = busta.voci.single()
        val rotta = BustaV2(busta.mittente, listOf(v.copy(cifrato = v.cifrato.copyOf().also { it[0] = (it[0] + 1).toByte() }))).codifica()
        assertNull(bob.leggi("alice", rotta))
        assertEquals("3", bob.leggi("alice", m))
    }

    @Test
    fun avviiIncrociatiSiRiallineano() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        // Si scrivono nello stesso istante, senza sessione: due avvii.
        val da = assertNotNull(alice.scrivi("bob", "da Alice"))
        val db = assertNotNull(bob.scrivi("alice", "da Bob"))
        assertEquals("da Alice", bob.leggi("alice", da))
        assertEquals("da Bob", alice.leggi("bob", db))
        repeat(3) { i ->
            val a = assertNotNull(alice.scrivi("bob", "a$i"))
            assertEquals("a$i", bob.leggi("alice", a))
            val b = assertNotNull(bob.scrivi("alice", "b$i"))
            assertEquals("b$i", alice.leggi("bob", b))
        }
    }

    @Test
    fun sessionePersaSiRicuceConUnNuovoAvvio() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        assertEquals("1", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "1"))))
        // Bob perde le sessioni (non le chiavi del dispositivo).
        bob.archivio.v2.keys.filter { it.startsWith("bob_s_") }.forEach { bob.archivio.v2.remove(it) }
        bob.gestore = bob.nuovo()
        // Quando Bob scrive, riparte da capo e Alice adotta la sessione nuova.
        assertEquals("2", alice.leggi("bob", assertNotNull(bob.scrivi("alice", "2"))))
        assertEquals("3", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "3"))))
    }

    @Test
    fun prekeyRuotateERicaricate() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        assertEquals(GestoreE2eV2.OPK_LOTTO, server.monouso.getValue("b1").size)
        val spk = server.chiavi.getValue("b1").signedPrekey.id
        // Un messaggio con la prekey vecchia, consegnato dopo la rotazione.
        val m = assertNotNull(alice.scrivi("bob", "in viaggio"))
        ora += GestoreE2eV2.ROTAZIONE_SPK_MS + 1
        bob.prepara()
        assertTrue(server.chiavi.getValue("b1").signedPrekey.id != spk)
        assertEquals("in viaggio", bob.leggi("alice", m))
        // La monouso usata e' sparita dall'archivio di Bob.
        assertEquals(GestoreE2eV2.OPK_LOTTO - 1, bob.archivio.v2.keys.count { it.startsWith("bob_opk_") })
        // Scorte basse: si ricaricano fino al lotto.
        repeat(GestoreE2eV2.OPK_LOTTO - 10) { server.monouso.getValue("b1").removeFirst() }
        bob.prepara()
        assertEquals(GestoreE2eV2.OPK_LOTTO, server.monouso.getValue("b1").size)
        // Dopo 30 giorni piu' la settimana la prekey vecchia si cancella.
        ora += GestoreE2eV2.CONSERVA_SPK_MS + 1
        bob.prepara()
        assertNull(bob.archivio.v2["bob_spk_$spk"])
    }

    @Test
    fun spentoESenzaChiaviNonPubblica() = runBlocking<Unit> {
        server.abilitato = false
        val (alice) = account("alice", "a1")
        alice.prepara()
        assertTrue(server.chiavi.isEmpty())
        assertTrue(alice.archivio.v2.isEmpty())
    }

    @Test
    fun accesoDopoLAperturaSiRicontrollaPresto() = runBlocking<Unit> {
        server.abilitato = false
        val (alice) = account("alice", "a1")
        // App aperta a interruttore spento: nessuna pubblicazione.
        alice.gestore.preparaChiavi("alice")
        assertTrue(server.chiavi.isEmpty())
        // Si accende: prima dei 15 minuti non si ricontrolla...
        server.abilitato = true
        ora += GestoreE2eV2.RICONTROLLO_MS - 1
        alice.gestore.preparaChiavi("alice")
        assertTrue(server.chiavi.isEmpty())
        // ...dopo si', senza aspettare le 6 ore.
        ora += 2
        alice.gestore.preparaChiavi("alice")
        assertTrue("a1" in server.chiavi)
        // Giro riuscito: il prossimo controllo e' fra 6 ore.
        val monouso = server.monouso.getValue("a1").size
        server.monouso.getValue("a1").clear()
        ora += GestoreE2eV2.RICONTROLLO_MS + 1
        alice.gestore.preparaChiavi("alice")
        assertTrue(server.monouso.getValue("a1").isEmpty())
        ora += GestoreE2eV2.CONTROLLO_OGNI_MS
        alice.gestore.preparaChiavi("alice")
        assertEquals(monouso, server.monouso.getValue("a1").size)
    }

    @Test
    fun logoutENuovoAccessoNelloStessoProcessoRipubblicaSubito() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        alice.gestore.preparaChiavi("alice")
        assertTrue("a1" in server.chiavi)
        // Logout: archivio v2 azzerato e chiavi tolte dal server (dispositivo
        // revocato), ma l'app resta aperta con lo stesso gestore.
        alice.archivio.v2.clear()
        server.chiavi.remove("a1")
        ora += 60_000
        alice.gestore.preparaChiavi("alice")
        assertTrue("a1" in server.chiavi)
    }

    @Test
    fun dopoUnLogoutLeMonousoVecchieSpariscono() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        // Logout di Bob: archivio azzerato, dispositivo e chiavi sul server restano.
        bob.archivio.v2.clear()
        bob.gestore = bob.nuovo()
        bob.prepara()
        assertEquals(GestoreE2eV2.OPK_LOTTO, server.monouso.getValue("b1").size)
        // Qualunque monouso Alice riceva, Bob la sa aprire.
        assertEquals("dopo il logout", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "dopo il logout"))))
    }

    @Test
    fun primoMessaggioSenzaChiaveDelMittenteSiRiconsegna() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        // Chat nuova: il primo messaggio arriva prima che Alice conosca la
        // chiave di Bob. Non si apre, ma si chiede la riconsegna.
        val m1 = assertNotNull(bob.scrivi("alice", "ciao"))
        assertNull(alice.gestore.apri("alice", "m1", "bob", null, m1))
        alice.gestore.inviaRichieste()
        assertEquals(listOf(Triple("a1", "b1", listOf("m1") to false)), server.riconsegne)
        // Niente e' stato consumato: con la chiave lo stesso avvio si apre.
        assertEquals("ciao", alice.leggi("bob", m1, "m1-bis"))
        // E si apre anche la riconsegna di Bob, che riparte da capo.
        ora += GestoreE2eV2.PACCHETTO_VALIDO_MS + 1
        val di_nuovo = assertNotNull(bob.gestore.sigillaPer("bob", "alice", server.identita.getValue("alice"), "a1", "ciao"))
        assertEquals("ciao", alice.gestore.apri("alice", "m1", "bob", server.identita["bob"], di_nuovo, riconsegna = true))
        assertEquals("2", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "2"))))
        assertEquals("3", alice.leggi("bob", assertNotNull(bob.scrivi("alice", "3"))))
    }

    @Test
    fun ripristinoChiestoDaChiHaPersoLaSessione() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        assertEquals("1", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "1"))))
        assertEquals("2", alice.leggi("bob", assertNotNull(bob.scrivi("alice", "2"))))
        // Bob perde le sessioni; Alice continua sulla sua.
        bob.archivio.v2.keys.filter { it.startsWith("bob_s_") }.forEach { bob.archivio.v2.remove(it) }
        bob.gestore = bob.nuovo()
        val persa = assertNotNull(alice.scrivi("bob", "3"))
        assertNull(bob.leggi("alice", persa, "m3"))
        bob.gestore.inviaRichieste()
        assertTrue(("b1" to "a1") in server.ripristini)
        assertEquals(listOf(Triple("b1", "a1", listOf("m3") to false)), server.riconsegne)
        // Il prossimo messaggio di Alice riparte da capo e Bob lo apre.
        ora += GestoreE2eV2.PACCHETTO_VALIDO_MS + 1
        assertEquals("4", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "4"))))
        assertTrue(server.ripristini.isEmpty())
        assertEquals("5", alice.leggi("bob", assertNotNull(bob.scrivi("alice", "5"))))
        assertEquals("6", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "6"))))
        // Lo stesso messaggio non si richiede due volte.
        assertNull(bob.leggi("alice", persa, "m3"))
        bob.gestore.inviaRichieste()
        assertEquals(1, server.riconsegne.size)
    }

    @Test
    fun messaggioNonApertoVieneRiconsegnato() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        assertEquals("1", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "1")), "m1"))
        assertEquals("2", alice.leggi("bob", assertNotNull(bob.scrivi("alice", "2")), "m2"))
        // Logout di Bob: perde tutto, ripubblica.
        bob.archivio.v2.clear(); bob.gestore = bob.nuovo(); bob.prepara()
        val persa = assertNotNull(alice.scrivi("bob", "non perdermi"))
        assertNull(bob.leggi("alice", persa, "m3"))
        bob.gestore.inviaRichieste()
        assertEquals(listOf(Triple("b1", "a1", listOf("m3") to false)), server.riconsegne)
        // Alice la riconsegna al solo dispositivo di Bob, ripartendo da capo.
        ora += GestoreE2eV2.PACCHETTO_VALIDO_MS + 1
        val di_nuovo = assertNotNull(alice.gestore.sigillaPer("alice", "bob", server.identita.getValue("bob"), "b1", "non perdermi"))
        assertEquals(listOf("b1"), BustaV2.decodifica(di_nuovo).voci.map { it.dispositivo })
        assertEquals("non perdermi", bob.gestore.apri("bob", "m3", "alice", server.identita["alice"], di_nuovo, riconsegna = true))
        // E la conversazione continua sulla sessione nuova.
        assertEquals("4", alice.leggi("bob", assertNotNull(bob.scrivi("alice", "4"))))
        assertEquals("5", bob.leggi("alice", assertNotNull(alice.scrivi("bob", "5"))))
    }

    @Test
    fun riconsegnaCheNonSiApreVaInV1() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        val m = assertNotNull(alice.scrivi("bob", "x"))
        val v = BustaV2.decodifica(m).voci.single()
        val rotta = BustaV2("a1", listOf(v.copy(cifrato = v.cifrato.copyOf().also { it[3] = (it[3] + 1).toByte() }))).codifica()
        assertNull(bob.gestore.apri("bob", "m9", "alice", server.identita["alice"], rotta, riconsegna = true))
        bob.gestore.inviaRichieste()
        assertEquals(listOf(Triple("b1", "a1", listOf("m9") to true)), server.riconsegne)
    }

    @Test
    fun voceMancanteVieneRichiesta() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob1) = account("bob", "b1")
        alice.prepara(); bob1.prepara()
        val m = assertNotNull(alice.scrivi("bob", "prima del secondo telefono"))
        // Un secondo telefono di Bob, gia' con le chiavi, riceve una busta senza la sua voce.
        val bob2 = Dispositivo("bob", "b2")
        server.dispositivi.getValue("bob") += "b2"
        bob2.prepara()
        assertNull(bob2.leggi("alice", m, "m1"))
        bob2.gestore.inviaRichieste()
        assertEquals(listOf(Triple("b2", "a1", listOf("m1") to false)), server.riconsegne)
    }

    @Test
    fun ilProprioTestoSopravviveAllaChiusuraPrimaDellEco() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        alice.prepara(); bob.prepara()
        val m = assertNotNull(alice.scrivi("bob", "mio"))
        alice.gestore = alice.nuovo()   // app chiusa prima dell'eco
        assertEquals("mio", alice.leggi("alice", m, "m1"))
        assertTrue(alice.archivio.v2.keys.none { it.startsWith("alice_out_") })
    }

    // ── Gruppi (spec par. 13) ───────────────────────────────────────────

    @Test
    fun gruppoFraPiuDispositivi() = runBlocking<Unit> {
        val (a1, a2) = account("alice", "a1", "a2")
        val (bob) = account("bob", "b1")
        val (carla) = account("carla", "c1")
        listOf(a1, a2, bob, carla).forEach { it.prepara() }
        server.gruppi["G"] = mutableListOf("alice", "bob", "carla")

        val m1 = assertNotNull(a1.scriviGruppo("G", "ciao a tutti"))
        for (d in listOf(a2, bob, carla)) assertEquals("ciao a tutti", d.leggiIn("G", true, "alice", m1, "m1"))
        assertEquals("ciao a tutti", a1.leggiIn("G", true, "alice", m1, "m1"))
        // Il contenuto interno porta la chat.
        repeat(3) { i ->
            val b = assertNotNull(bob.scriviGruppo("G", "b$i"))
            for (d in listOf(a1, a2, carla)) assertEquals("b$i", d.leggiIn("G", true, "bob", b))
            val c = assertNotNull(carla.scriviGruppo("G", "c$i"))
            for (d in listOf(a1, a2, bob)) assertEquals("c$i", d.leggiIn("G", true, "carla", c))
        }
        // Le stesse sessioni servono anche al 1:1.
        val privato = assertNotNull(bob.scrivi("carla", "solo per te"))
        assertEquals("solo per te", carla.leggiIn("chat-bc", false, "bob", privato))

        // File nel gruppo: chiave propria nella busta.
        assertTrue(a1.gestore.mediaPossibiliGruppo("alice", "G"))
        val k = a1.gestore.chiaveFile()
        val foto = assertNotNull(a1.gestore.sigillaGruppo("alice", "G", "", true, k))
        val (resto, chiave) = ProtocolloV2.separaChiaveMedia(carla.leggiIn("G", true, "alice", foto))
        assertEquals("", resto)
        assertTrue(k.contentEquals(chiave))
    }

    @Test
    fun gruppoLegatoAllaChat() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        listOf(alice, bob).forEach { it.prepara() }
        server.gruppi["G"] = mutableListOf("alice", "bob")
        server.gruppi["H"] = mutableListOf("alice", "bob")

        // Il server mette un messaggio del gruppo G nel gruppo H, o in una chat 1:1: scartato.
        assertNull(bob.leggiIn("H", true, "alice", assertNotNull(alice.scriviGruppo("G", "x"))))
        assertNull(bob.leggiIn("G", false, "alice", assertNotNull(alice.scriviGruppo("G", "y"))))
        // Un messaggio 1:1 messo in un gruppo: scartato.
        assertNull(bob.leggiIn("G", true, "alice", assertNotNull(alice.scrivi("bob", "privato"))))
        // Al posto giusto si apre (anche se la chat non e' ancora in locale).
        assertEquals("ok", bob.leggiIn("G", true, "alice", assertNotNull(alice.scriviGruppo("G", "ok"))))
        assertEquals("ok2", bob.leggiIn("G", null, "alice", assertNotNull(alice.scriviGruppo("G", "ok2"))))
        assertEquals("ok3", bob.leggiIn("ab", false, "alice", assertNotNull(alice.scrivi("bob", "ok3"))))
        assertEquals("ok4", bob.leggiIn("ab", null, "alice", assertNotNull(alice.scrivi("bob", "ok4"))))
        // Senza contesto (archivio fra propri dispositivi) nessun controllo.
        assertEquals("ok5", bob.leggi("alice", assertNotNull(alice.scriviGruppo("G", "ok5"))))
    }

    @Test
    fun gruppoResteV1SeQualcunoNonLoApre() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob1, bob2) = account("bob", "b1", "b2")
        listOf(alice, bob1, bob2).forEach { it.prepara() }
        server.gruppi["G"] = mutableListOf("alice", "bob")
        assertNotNull(alice.scriviGruppo("G", "v2"))

        // Un telefono di Bob con la build di oggi (non dichiara i gruppi): v1.
        server.chiavi["b2"] = server.chiavi.getValue("b2").copy(groups = false)
        alice.gestore = alice.nuovo()
        assertNull(alice.scriviGruppo("G", "v1"))
        assertTrue(!alice.gestore.mediaPossibiliGruppo("alice", "G"))
        // Il 1:1 non cambia.
        assertNotNull(alice.scrivi("bob", "1:1 sempre v2"))
        // Aggiornato, ripubblica da solo e il gruppo torna v2.
        bob2.gestore = bob2.nuovo(); bob2.prepara()
        assertTrue(server.chiavi.getValue("b2").groups)
        alice.gestore = alice.nuovo()
        assertNotNull(alice.scriviGruppo("G", "di nuovo v2"))

        // Interruttore E2E_V2_GRUPPI spento: v1.
        server.gruppiAttivi = false
        alice.gestore = alice.nuovo()
        assertNull(alice.scriviGruppo("G", "spento"))
    }

    @Test
    fun gruppoNuovoMembroEUscite() = runBlocking<Unit> {
        val (alice) = account("alice", "a1")
        val (bob) = account("bob", "b1")
        val (carla) = account("carla", "c1")
        listOf(alice, bob, carla).forEach { it.prepara() }
        server.gruppi["G"] = mutableListOf("alice", "bob")
        // Pacchetto in memoria per 30 s: Carla entra subito dopo, la busta non ha la sua voce.
        // (il primo invio consuma le monouso e rifa' il pacchetto; il secondo lo tiene)
        assertNotNull(alice.scriviGruppo("G", "prima"))
        assertNotNull(alice.scriviGruppo("G", "prima ancora"))
        server.gruppi.getValue("G").add("carla")
        val m = assertNotNull(alice.scriviGruppo("G", "appena entrata"))
        assertNull(carla.leggiIn("G", true, "alice", m, "m1"))
        carla.gestore.inviaRichieste()
        assertTrue(server.riconsegne.any { it.first == "c1" && it.second == "a1" && "m1" in it.third.first })
        // Alice riconsegna per il solo dispositivo di Carla, legata al gruppo.
        val r = assertNotNull(alice.gestore.sigillaPer("alice", "carla", server.identita.getValue("carla"), "c1",
            "appena entrata", gruppo = "G"))
        assertEquals("appena entrata", carla.leggiIn("G", true, "alice", r, "m1"))
        // Dopo la cache (o un cambio di composizione), la voce c'e'.
        alice.gestore.dimenticaGruppo("G")
        assertEquals("ora si'", carla.leggiIn("G", true, "alice", assertNotNull(alice.scriviGruppo("G", "ora si'"))))

        // Bob esce: i messaggi dopo non hanno la sua voce.
        server.gruppi.getValue("G").remove("bob")
        alice.gestore.dimenticaGruppo("G")
        val dopo = assertNotNull(alice.scriviGruppo("G", "senza Bob"))
        assertNull(BustaV2.decodifica(dopo).voce("b1"))
        assertEquals("senza Bob", carla.leggiIn("G", true, "alice", dopo))
    }
}
