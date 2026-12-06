<?php
// Careful counterpart of errors_vulnerable.php: errors go to the log, visitors get a plain line.
ini_set('display_errors', '0');
ini_set('log_errors', '1');

try {
    run_report();
} catch (Exception $e) {
    error_log($e->getTraceAsString());
    echo 'Something went wrong.';
}
