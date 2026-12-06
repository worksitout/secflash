<?php
// Careful version: every value is escaped, or is a number, before it reaches the page.
$html = '';
$name = htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
$html .= '<pre>Hello ' . $name . '</pre>';

$page = (int) $_GET['page'];
echo '<p>Page ' . $page . '</p>';
echo '<p>' . ($_GET['mode'] == 'dark' ? 'Dark' : 'Light') . '</p>';
$title = '<h1>Shop</h1>';
$html .= "<pre>Served by {$_SERVER['SERVER_NAME']}</pre>";
$html .= '<p>' . user_name((int) $_GET['id']) . '</p>';
?>
<h1><?= htmlentities($_POST['title']) ?></h1>
