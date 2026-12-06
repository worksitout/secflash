<?php
// Sample for sf-php-extract: must stay quiet. Existing variables are kept, the names get a
// prefix, the result goes into an array, or the data is the app's own.
extract($_POST, EXTR_SKIP);
extract($_GET, EXTR_PREFIX_ALL, 'form');
parse_str($_SERVER['QUERY_STRING'], $query);
extract($template_vars);
extract(['title' => 'Home', 'year' => date('Y')]);
