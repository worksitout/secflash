<?php
// Careful version: the template is the app's own text; the visitor's text is a value in it.
function hello(\Twig\Environment $twig)
{
    return $twig->createTemplate('Hello {{ name }}')->render(['name' => $_GET['name']]);
}
