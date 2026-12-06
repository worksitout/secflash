<?php
// Sample for own-php-upload: the upload lands in a served folder under the name the browser
// sent; the only check is the type the browser says it is.
$target = __DIR__ . '/uploads/';
$target .= basename($_FILES['picture']['name']);
$type = $_FILES['picture']['type'];

if ($type === 'image/jpeg' || $type === 'image/png') {
    move_uploaded_file($_FILES['picture']['tmp_name'], $target); // expect: own-php-upload
}
