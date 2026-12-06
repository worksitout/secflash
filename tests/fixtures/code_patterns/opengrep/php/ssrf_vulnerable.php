<?php
// Sample for sf-php-ssrf (plain PHP, Laravel, Guzzle): must be caught on the marked lines.
$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, $_GET['url']); // expect: sf-php-ssrf
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
$page = curl_exec($ch);

$feed = curl_init($_POST['feed']); // expect: sf-php-ssrf
$hook = curl_init();
curl_setopt_array($hook, [CURLOPT_RETURNTRANSFER => true, CURLOPT_URL => 'http://' . $_GET['host'] . '/hook']); // expect: sf-php-ssrf
$headers = get_headers($_GET['link']); // expect: sf-php-ssrf

class PreviewController
{
    public function show(Request $request)
    {
        $avatar = Http::get($request->input('avatar_url')); // expect: sf-php-ssrf
        $client = new \GuzzleHttp\Client();
        $res = $client->request('GET', $request->query('target')); // expect: sf-php-ssrf
        return $avatar->body() . $res->getBody();
    }
}
