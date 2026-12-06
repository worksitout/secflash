package com.example.vault

import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Careful version: the key lives in the Android Keystore and every IV is new. */
object Crypto {
    private fun key(): SecretKey =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey("vault", null) as SecretKey

    fun seal(plain: ByteArray): Pair<ByteArray, ByteArray> {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(), GCMParameterSpec(128, iv))
        return iv to cipher.doFinal(plain)
    }
}
