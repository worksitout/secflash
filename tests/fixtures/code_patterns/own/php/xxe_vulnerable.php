<?php
// Sample for own-php-xxe: the XML reader is told to replace entities from outside.
function read_order(string $body): string
{
    libxml_disable_entity_loader(false); // expect: own-php-xxe
    $doc = new DOMDocument();
    $doc->loadXML($body, LIBXML_NOENT | LIBXML_DTDLOAD); // expect: own-php-xxe
    return $doc->textContent;
}
