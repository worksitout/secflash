<?php
// Sample for sf-php-redirect: must stay quiet. The address is the app's own; the visitor fills in
// a part of the path, or the value is checked against a list first.
header('Location: /items?id=' . $_GET['id']);
header("Location: /search?q={$_GET['q']}");
header('Location: ' . BASE_URL . '/login');
header('Content-Disposition: attachment; filename="' . $_GET['name'] . '"');

$next = $_GET['next'];
if (!in_array($next, ['/', '/account', '/orders'], true)) {
    $next = '/';
}
header('Location: ' . $next);

function finish($request)
{
    if ($request->has('saved')) {
        return redirect('/items/' . $request->input('id'));
    }
    if ($request->has('list')) {
        return redirect(route('items.show', ['item' => $request->input('id')]));
    }
    return redirect()->to(parse_url($request->input('next'), PHP_URL_PATH));
}

function copyBook($request, $cloner, $book)
{
    $copy = $cloner->cloneBook($book, $request->input('name'));
    return redirect($copy->getUrl());
}

function back($request, $base)
{
    $returnUrl = $request->input('return');
    $wanted = parse_url($returnUrl);
    $own = parse_url($base);
    if (($wanted['host'] ?? '') !== ($own['host'] ?? '')) {
        return redirect($base);
    }
    return redirect($returnUrl);
}
