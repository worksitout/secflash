<?php
// Careful counterpart of upload_vulnerable.php: the ending is checked against a list and the
// stored name is one the app makes.
$name = $_FILES['picture']['name'];
$ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
if (in_array($ext, ['jpg', 'png'], true)) {
    $target = __DIR__ . '/uploads/' . bin2hex(random_bytes(16)) . '.' . $ext;
    move_uploaded_file($_FILES['picture']['tmp_name'], $target);
}
