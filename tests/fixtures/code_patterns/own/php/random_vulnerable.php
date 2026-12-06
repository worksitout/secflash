<?php
// Sample for own-php-random: a CSRF token and a reset code made with guessable generators.
session_start();
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = md5(uniqid()); // expect: own-php-random
}
$reset_code = mt_rand(100000, 999999); // expect: own-php-random
