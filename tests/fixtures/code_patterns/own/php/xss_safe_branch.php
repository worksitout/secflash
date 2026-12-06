<?php
// Careful version: every branch escapes, a value that fails its check is replaced, and a loop
// over the app's own list prints the app's own text.

foreach ($_COOKIE as $name => $value) {
    echo '<tr><td>' . htmlspecialchars($name) . '</td><td>' . htmlspecialchars($value) . '</td></tr>';
}

if ($short) {
    $title = htmlspecialchars(substr($_GET['title'], 0, 20));
} else {
    $title = htmlspecialchars($_GET['title']);
}

$page = $_GET['page'];
if (!ctype_digit($page)) {
    $page = '1';
}

foreach (array('Home', 'Orders') as $label) {
    echo "<li>$label</li>";
}
?>
<title><?php echo $title; ?> (<?php echo $page; ?>)</title>
