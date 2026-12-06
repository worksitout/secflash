<?php
// Sample for own-php-weak-id: a session cookie whose value the next visitor can work out.

function sign_in_counted() {
    $_SESSION['last_id']++;
    $value = $_SESSION['last_id'];
    setcookie('shop_session', $value); // expect: own-php-weak-id
}

function sign_in_timed() {
    $value = md5(time());
    setcookie('auth_token', $value, time() + 3600, '/'); // expect: own-php-weak-id
}

function sign_in_random() {
    session_id(uniqid()); // expect: own-php-weak-id
    setcookie('remember_me', mt_rand()); // expect: own-php-weak-id
}
