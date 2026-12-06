<?php
// Sample for sf-php-extract (plain PHP): must be caught on the marked lines.
$is_admin = false;
extract($_REQUEST); // expect: sf-php-extract
extract($_POST, EXTR_OVERWRITE); // expect: sf-php-extract
parse_str($_SERVER['QUERY_STRING']); // expect: sf-php-extract
$fields = $_GET['fields'];
extract($fields); // expect: sf-php-extract
