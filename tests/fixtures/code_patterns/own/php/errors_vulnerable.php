<?php
// Sample for own-php-errors: errors and their traces printed for every visitor.
ini_set('display_errors', '1'); // expect: own-php-errors

try {
    run_report();
} catch (Exception $e) {
    echo '<pre>' . $e->getTraceAsString() . '</pre>'; // expect: own-php-errors
}
