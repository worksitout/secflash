<?php
// Sample for sf-php-code: must stay quiet. The code is the app's own, or the name is checked.
$value = eval('return 6 * 7;');
assert($_GET['count'] > 0);
assert(is_array($rows));

function format_text($text)
{
    $callback = $_GET['callback'];
    if (in_array($callback, ['strtoupper', 'strtolower'], true)) {
        return call_user_func($callback, $text);
    }
    return $text;
}

$text = preg_replace('/\[b\](.*?)\[\/b\]/i', $_POST['replacement'], $post);
$upper = call_user_func('strtoupper', $_GET['name']);
$double = call_user_func_array([$calculator, 'double'], [$_GET['n']]);
