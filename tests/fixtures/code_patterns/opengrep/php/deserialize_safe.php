<?php
// Sample for sf-php-deserialize: must stay quiet. No classes allowed, JSON, or the app's own data.
$cart = unserialize($_COOKIE['cart'], ['allowed_classes' => false]);
$prefs = json_decode($_POST['prefs'], true);
$cached = unserialize(file_get_contents(__DIR__ . '/cache/report.ser'));
$row = unserialize($db_row['settings']);
