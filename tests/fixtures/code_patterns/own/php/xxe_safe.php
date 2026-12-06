<?php
// Careful version: entities are left alone (the default since PHP 8).
function read_order(string $body): string
{
    $doc = new DOMDocument();
    $doc->loadXML($body, LIBXML_NONET);
    return $doc->textContent; // LIBXML_NOENT would be the mistake
}
