<?php
// Careful version: session values come from the system's random source; a counter or the
// time only ends up in cookies that sign nobody in.

function sign_in() {
    $value = bin2hex(random_bytes(20));
    setcookie('shop_session', $value, time() + 3600, '/', '', true, true);
}

function remember_visit() {
    $_SESSION['visits']++;
    setcookie('visits', $_SESSION['visits']);
    setcookie('last_seen', time());
}

function resume($id) {
    session_id($id);
    session_start();
}
