<?php
// Sample for own-php-unzip: an uploaded archive is unpacked without looking at what is in it.
function import_theme(): bool
{
    $zip = new ZipArchive();
    if ($zip->open($_FILES['theme']['tmp_name']) !== true) {
        return false;
    }
    $zip->extractTo(__DIR__ . '/themes'); // expect: own-php-unzip
    return $zip->close();
}
