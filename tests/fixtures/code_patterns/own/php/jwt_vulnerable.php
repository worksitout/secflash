<?php
// Sample for the own-php-jwt rules: "none" allowed and a short secret written in the code.
use Firebase\JWT\JWT;

function issue(array $claims): string
{
    return JWT::encode($claims, 'topsecret', 'HS256'); // expect: own-php-jwt-secret
}

function read(string $token, $key)
{
    return JWT::decode($token, $key, ['HS256', 'none']); // expect: own-php-jwt-none
}
