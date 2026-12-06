<?php
// Careful version: one fixed algorithm and a key from the environment.
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

function issue(array $claims): string
{
    return JWT::encode($claims, getenv('JWT_SECRET'), 'HS256');
}

function read(string $token)
{
    return JWT::decode($token, new Key(getenv('JWT_SECRET'), 'HS256'));
}
