<?php
// Careful counterpart of csp_vulnerable.php: a new nonce for every page.
$nonce = base64_encode(random_bytes(16));
header("Content-Security-Policy: script-src 'self' 'nonce-{$nonce}';");
