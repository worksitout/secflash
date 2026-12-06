<?php
// Included by include_safe.php: the request picks one of the app's own pages, never the name.
$wanted = $_GET['page'] ?? 'home';
if ($wanted === 'help') {
    $chosen = 'help.php';
} else {
    $chosen = 'home.php';
}
