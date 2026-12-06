<?php
// Sample for own-php-csp: inline scripts allowed, and a nonce that never changes.
$policy = "Content-Security-Policy: script-src 'self' 'unsafe-inline' 'nonce-TmV2ZXJDaGFuZ2Vz';"; // expect: own-php-csp
header($policy);
