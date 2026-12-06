<?php
// Sample for sf-php-include (plain PHP): must be caught on the marked lines.
include $_GET['page']; // expect: sf-php-include
include 'pages/' . $_GET['page'] . '.php'; // expect: sf-php-include
$lang = $_COOKIE['lang'];
require_once "lang/$lang.php"; // expect: sf-php-include
require __DIR__ . '/modules/' . $_REQUEST['module'] . '/index.php'; // expect: sf-php-include
include_once($_POST['theme'] . '/header.php'); // expect: sf-php-include
