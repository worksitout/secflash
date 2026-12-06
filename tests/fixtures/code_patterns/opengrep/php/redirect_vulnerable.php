<?php
// Sample for sf-php-redirect (plain PHP): must be caught on the marked lines.
header("Location: " . $_GET['next']); // expect: sf-php-redirect
header('Location: ' . urldecode($_POST['return'])); // expect: sf-php-redirect
header("Location: {$_COOKIE['last_page']}"); // expect: sf-php-redirect
$back = $_REQUEST['back'];
header("Location: $back", true, 302); // expect: sf-php-redirect
