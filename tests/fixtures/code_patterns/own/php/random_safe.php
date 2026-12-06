<?php
// Careful counterpart of random_vulnerable.php: random_bytes for secrets, rand for the rest.
session_start();
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$reset_code = random_int(100000, 999999);
$colour = ['red', 'blue'][rand(0, 1)];
