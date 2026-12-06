<?php
// Sample for sf-php-ssrf: must stay quiet. The host is fixed, or checked against a list.
$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, 'https://api.example.com/users/' . $_GET['id']);
curl_setopt($ch, CURLOPT_URL, "https://api.example.com/users/{$_GET['id']}");
curl_setopt($ch, CURLOPT_TIMEOUT, intval($_GET['timeout']));
curl_setopt($ch, CURLOPT_POSTFIELDS, $_POST['body']);

function load_feed()
{
    $feed = $_POST['feed'];
    if (!in_array($feed, ['https://feeds.example.com/a', 'https://feeds.example.com/b'], true)) {
        return null;
    }
    return curl_init($feed);
}

function check_hook()
{
    $hook = $_GET['hook'];
    if (is_allowed_url($hook)) {
        return get_headers($hook);
    }
    return [];
}

function login_server()
{
    $server = $_GET['server'];
    if (!isAuthorizedLoginServer($server)) {
        return [];
    }
    return get_headers($server . '/oauth/token');
}

class PreviewController
{
    public function show(Request $request)
    {
        // The request object's own get() is not an outgoing call.
        $name = $request->get('name');
        return Http::get('https://api.example.com/avatars/' . $name);
    }
}
