<?php
// Careful counterpart of include_vulnerable.php: the included file picks the page from a fixed
// list, and the request only chooses which of the app's own names is used.
require_once __DIR__ . '/include_safe_pages.php';

include($chosen);

$name = basename($_GET['part']);
include __DIR__ . '/parts/' . (in_array($name, ['a', 'b'], true) ? $name : 'a') . '.php';
include 'parts/header.php';
