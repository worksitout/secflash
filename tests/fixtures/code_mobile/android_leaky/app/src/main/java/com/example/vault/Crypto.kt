package com.example.vault

import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Sample: the key and the IV are written in the code. */
object Crypto {
    private const val KEY = "0123456789abcdef"

    fun seal(plain: ByteArray): ByteArray {
        val key = SecretKeySpec(KEY.toByteArray(), "AES")
        val iv = IvParameterSpec(ByteArray(16))
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, key, iv)
        return cipher.doFinal(plain)
    }
}
