<?php
// Sample for own-php-include: the page to show comes from the request, here and in a file this
// one includes (PHP shares the variables of an included file).
define('PAGES', __DIR__ . '/');

$level = 'low';
require_once PAGES . "include_vulnerable_{$level}.php";

if (isset($page)) {
    include($page); // expect: own-php-include
}

include 'parts/' . $_GET['part'] . '.php'; // expect: own-php-include
