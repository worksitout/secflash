<?php
// Careful counterpart of crypto_vulnerable.php: an authenticated mode with a fresh nonce, and
// bit flags combined with XOR, which is no cipher.
function seal($data, $key) {
    $iv = random_bytes(12);
    $sealed = openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return $iv . $tag . $sealed;
}

$flags = $flags ^ FLAG_ACTIVE;
