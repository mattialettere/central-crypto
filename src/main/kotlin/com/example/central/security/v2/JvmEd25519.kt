package com.example.central.security.v2

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec

/** Ed25519 on a plain JVM (java.security, JDK 15+): used by the tests and by any JVM client. */
object JvmEd25519 : Ed25519Primitives {
    override fun publicKey(seed: ByteArray): ByteArray {
        // Il generatore di EdDSA prende i 32 byte della privata dal generatore
        // casuale: dandogli il seme si ottiene la coppia di quel seme.
        val finto = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) { seed.copyInto(bytes) }
        }
        val kp = KeyPairGenerator.getInstance("Ed25519").apply { initialize(NamedParameterSpec.ED25519, finto) }.generateKeyPair()
        return kp.public.encoded.takeLast(32).toByteArray()
    }

    override fun sign(seed: ByteArray, message: ByteArray): ByteArray {
        val priv = KeyFactory.getInstance("Ed25519").generatePrivate(EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed))
        return Signature.getInstance("Ed25519").apply { initSign(priv); update(message) }.sign()
    }

    override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean = runCatching {
        // SubjectPublicKeyInfo di Ed25519: 12 byte fissi + i 32 della chiave.
        val prefisso = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
        val pub = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(prefisso + publicKey))
        Signature.getInstance("Ed25519").apply { initVerify(pub); update(message) }.verify(signature)
    }.getOrDefault(false)
}
