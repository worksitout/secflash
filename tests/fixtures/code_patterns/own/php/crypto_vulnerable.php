<?php
// Sample for own-php-xor and own-php-weak-cipher: a home-made XOR "cipher" with a fixed key,
// and AES in ECB mode, which shows where blocks repeat.
function scramble($text, $key) {
    $out = '';
    for ($i = 0; $i < strlen($text); $i++) {
        $out .= $text[$i] ^ $key[$i % strlen($key)]; // expect: own-php-xor
    }
    return $out;
}

function seal($data, $key) {
    return openssl_encrypt($data, 'aes-128-ecb', $key, OPENSSL_RAW_DATA); // expect: own-php-weak-cipher
}
