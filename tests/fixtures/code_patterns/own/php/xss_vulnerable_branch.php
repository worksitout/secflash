<?php
// Sample for own-php-xss: request data that reaches the page through a loop, or through the
// other branch of an if/else whose last branch escapes it.

foreach ($_COOKIE as $name => $value) {
    echo '<tr><td>' . $name . '</td><td>' . $value . '</td></tr>'; // expect: own-php-xss
}

if (!$strict) {
    $title = $_GET['title'];
} else {
    $title = htmlspecialchars($_GET['title']);
}
?>
<title><?php echo $title; // expect: own-php-xss ?></title>
