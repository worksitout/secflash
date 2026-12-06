<?php
// Sample for sf-php-code (plain PHP): must be caught on the marked lines.
eval($_POST['code']); // expect: sf-php-code
$formula = 'return ' . $_GET['formula'] . ';';
$value = eval($formula); // expect: sf-php-code
assert($_GET['check']); // expect: sf-php-code
$fn = create_function('$x', 'return $x * ' . $_GET['factor'] . ';'); // expect: sf-php-code
$out = call_user_func($_GET['callback'], $value); // expect: sf-php-code
$text = preg_replace('/\[b\](.*?)\[\/b\]/e', $_POST['replacement'], $post); // expect: sf-php-code
