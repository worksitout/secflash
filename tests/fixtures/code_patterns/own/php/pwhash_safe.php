<?php
// Careful version: PHP's own password hasher; MD5 only for a cache key.
function register(PDO $db, string $user)
{
    $hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
    $db->prepare('INSERT INTO users (name, pass) VALUES (?, ?)')->execute([$user, $hash]);
}

function cache_key(string $url): string
{
    return md5($url);
}
