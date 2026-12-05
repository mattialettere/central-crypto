package com.example.central.util

import com.example.central.security.v2.PrimitiveV2
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import com.google.crypto.tink.subtle.X25519
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Le primitive del protocollo E2E v2 su Android: Tink per X25519 ed Ed25519
 * (come CryptoCore per il v1), javax.crypto per HMAC e AES-GCM.
 * Verificate da app/src/test/.../CryptoV2VectorsTest.kt.
 */
object TinkPrimitiveV2 : PrimitiveV2 {
    private val random = SecureRandom()

    override fun randomBytes(count: Int) = ByteArray(count).also { random.nextBytes(it) }

    override fun x25519PrivateKey(): ByteArray = X25519.generatePrivateKey()

    override fun x25519PublicKey(privateKey: ByteArray): ByteArray = X25519.publicFromPrivate(privateKey)

    override fun x25519SharedSecret(privateKey: ByteArray, publicKey: ByteArray): ByteArray =
        X25519.computeSharedSecret(privateKey, publicKey)

    override fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

    override fun aesGcmEncryptAad(key: ByteArray, iv: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            updateAAD(aad)
        }.doFinal(plaintext)

    override fun aesGcmDecryptAad(key: ByteArray, iv: ByteArray, ciphertextAndTag: ByteArray, aad: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            updateAAD(aad)
        }.doFinal(ciphertextAndTag)

    override fun ed25519PublicKey(seed: ByteArray): ByteArray =
        Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey

    override fun ed25519Sign(seed: ByteArray, message: ByteArray): ByteArray = Ed25519Sign(seed).sign(message)

    override fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        try {
            Ed25519Verify(publicKey).verify(signature, message)
            true
        } catch (e: GeneralSecurityException) {
            false
        } catch (e: IllegalArgumentException) {
            false
        }
}
