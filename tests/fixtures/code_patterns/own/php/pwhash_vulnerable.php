<?php
// Sample for own-php-pwhash: a password hashed with MD5 or SHA-1.
function register(PDO $db, string $user)
{
    $pass = md5($_POST['password']); // expect: own-php-pwhash
    $db->prepare('INSERT INTO users (name, pass) VALUES (?, ?)')->execute([$user, $pass]);
}

function check(string $pwd, string $stored): bool
{
    return sha1($pwd) === $stored; // expect: own-php-pwhash
}

function legacy(string $password): string
{
    return hash('md5', $password); // expect: own-php-pwhash
}
