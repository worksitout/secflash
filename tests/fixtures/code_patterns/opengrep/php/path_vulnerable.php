<?php
// Sample for sf-php-path (plain PHP): must be caught on the marked lines.
$doc = file_get_contents('docs/' . $_GET['doc']); // expect: sf-php-path
readfile($_GET['file']); // expect: sf-php-path
$handle = fopen("exports/{$_POST['name']}.csv", 'w'); // expect: sf-php-path
file_put_contents('notes/' . $_POST['title'], $_POST['text']); // expect: sf-php-path
unlink('uploads/' . $_REQUEST['file']); // expect: sf-php-path

// The visitor names the uploaded file, so it can leave the folder or end in .php.
move_uploaded_file($_FILES['photo']['tmp_name'], 'uploads/' . $_FILES['photo']['name']); // expect: sf-php-path
