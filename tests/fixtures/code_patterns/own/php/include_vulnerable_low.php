<?php
// Included by include_vulnerable.php: sets the page from the request and lets it through after
// a check that removes "../" once (which "....//" survives).
$page = $_GET['page'];
$page = str_replace('../', '', $page);
