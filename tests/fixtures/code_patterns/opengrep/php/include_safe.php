<?php
// Sample for sf-php-include: must stay quiet. The file is fixed, or the name is checked first.
require_once __DIR__ . '/vendor/autoload.php';
include 'pages/home.php';

$page = $_GET['page'];
if (!in_array($page, ['home', 'about', 'contact'], true)) {
    $page = 'home';
}
include "pages/$page.php";

$lang = $_COOKIE['lang'];
if (preg_match('/^[a-z]{2}$/', $lang)) {
    require "lang/$lang.php";
}
include 'modules/' . basename($_GET['module']) . '.php';
include 'steps/step' . intval($_GET['step']) . '.php';
