<?php
// Sample for own-php-xss: the visitor's text is put into the page's HTML as it came.
$html = '';
$name = $_GET['name'];
$html .= '<pre>Hello ' . $name . '</pre>'; // expect: own-php-xss

function banner()
{
    $note = $_COOKIE['note'];
    return "<div class=\"note\">$note</div>"; // expect: own-php-xss
}

echo '<p>Search: ' . $_REQUEST['q'] . '</p>'; // expect: own-php-xss
$city = str_replace('<script>', '', $_GET['city']);
$html .= "<pre>From ${city}</pre>"; // expect: own-php-xss
$html .= "<pre>Agent {$_SERVER['HTTP_USER_AGENT']}</pre>"; // expect: own-php-xss
?>
<h1><?= $_POST['title'] ?></h1><!-- expect: own-php-xss -->
<p>Don't worry about the text out here: it isn't code.</p>
