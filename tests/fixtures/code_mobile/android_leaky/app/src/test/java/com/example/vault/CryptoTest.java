package com.example.vault;

/** A unit test: its fixed key is a test value and is not looked at. */
public class CryptoTest {
    byte[] key() {
        return new javax.crypto.spec.SecretKeySpec("0000000000000000".getBytes(), "AES").getEncoded();
    }
}
