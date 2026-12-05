package com.example.central.security.v2

import com.example.central.security.CryptoPrimitives

/**
 * Ed25519 della piattaforma: su iPhone CryptoKit (iosApp/iosApp/CentralEd25519.swift),
 * nei test JVM java.security. Separata da [CryptoPrimitives] per non toccare
 * l'implementazione Swift esistente.
 */
interface Ed25519Primitives {
    @Throws(Exception::class)
    fun publicKey(seed: ByteArray): ByteArray

    @Throws(Exception::class)
    fun sign(seed: ByteArray, message: ByteArray): ByteArray

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean
}

/** Le primitive v2 dell'iPhone (e dei test JVM): quelle v1 piu' Ed25519. */
class PortablePrimitiveV2(
    private val p: CryptoPrimitives,
    private val ed: Ed25519Primitives,
) : PrimitiveV2 {
    override fun randomBytes(count: Int) = p.randomBytes(count)
    override fun x25519PrivateKey() = p.x25519PrivateKey()
    override fun x25519PublicKey(privateKey: ByteArray) = p.x25519PublicKey(privateKey)
    override fun x25519SharedSecret(privateKey: ByteArray, publicKey: ByteArray) = p.x25519SharedSecret(privateKey, publicKey)
    override fun hmacSha256(key: ByteArray, data: ByteArray) = p.hmacSha256(key, data)
    override fun aesGcmEncryptAad(key: ByteArray, iv: ByteArray, plaintext: ByteArray, aad: ByteArray) =
        p.aesGcmEncryptAad(key, iv, plaintext, aad)
    override fun aesGcmDecryptAad(key: ByteArray, iv: ByteArray, ciphertextAndTag: ByteArray, aad: ByteArray) =
        p.aesGcmDecryptAad(key, iv, ciphertextAndTag, aad)
    override fun ed25519PublicKey(seed: ByteArray) = ed.publicKey(seed)
    override fun ed25519Sign(seed: ByteArray, message: ByteArray) = ed.sign(seed, message)
    override fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray) =
        ed.verify(publicKey, message, signature)
}

/**
 * L'Ed25519 della piattaforma, se c'e': su iPhone lo imposta Swift all'avvio
 * (CentralAvvio.avvia). Senza, il protocollo v2 resta spento e tutto va v1.
 */
object FirmeEd25519 {
    var piattaforma: Ed25519Primitives? = null
}
