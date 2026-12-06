<?php
// Sample for own-php-template: the visitor's text becomes the Twig template itself.
function preview(\Twig\Environment $twig)
{
    $layout = $_POST['layout'];
    $template = $twig->createTemplate($layout); // expect: own-php-template
    return $template->render([]);
}

function hello(\Twig\Environment $twig)
{
    return $twig->createTemplate('Hello ' . $_GET['name'])->render([]); // expect: own-php-template
}
