<?php
// Careful version: every entry's name is checked before anything is written.
function import_theme(): bool
{
    $zip = new ZipArchive();
    if ($zip->open($_FILES['theme']['tmp_name']) !== true) {
        return false;
    }
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = $zip->getNameIndex($i);
        if (!preg_match('/^[\w\-]+\.(css|png)$/', $name)) {
            return false;
        }
    }
    $zip->extractTo(__DIR__ . '/themes');
    return $zip->close();
}
