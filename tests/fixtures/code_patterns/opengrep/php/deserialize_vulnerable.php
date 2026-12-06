<?php
// Sample for sf-php-deserialize (plain PHP, Laravel): must be caught on the marked lines.
$cart = unserialize($_COOKIE['cart']); // expect: sf-php-deserialize
$prefs = unserialize(base64_decode($_POST['prefs'])); // expect: sf-php-deserialize
$state = unserialize($_GET['state'], ['allowed_classes' => true]); // expect: sf-php-deserialize

class ImportController
{
    public function store(Request $request)
    {
        return unserialize($request->input('payload')); // expect: sf-php-deserialize
    }
}
