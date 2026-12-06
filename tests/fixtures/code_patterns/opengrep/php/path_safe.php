<?php
// Sample for sf-php-path: must stay quiet. Only the file name is kept, the path is checked, the
// file is a number, or the address has a fixed host.
$doc = file_get_contents('docs/' . basename($_GET['doc']));
$page = file_get_contents('pages/' . intval($_GET['id']) . '.html');
$upload = file_get_contents($_FILES['photo']['tmp_name']);
move_uploaded_file($_FILES['photo']['tmp_name'], 'uploads/' . bin2hex(random_bytes(16)) . '.jpg');
$rates = file_get_contents('https://api.example.com/rates/' . $_GET['currency']);
$body = file_get_contents('php://input');

function send_export($name)
{
    $path = realpath('exports/' . $name);
    if (strpos($path, realpath('exports')) !== 0) {
        http_response_code(404);
        return;
    }
    readfile($path);
}

send_export($_GET['name']);

// A record looked up by the request's id holds stored data, not this request.
function send_upload($request)
{
    $upload = Upload::find($request->input('id'));
    readfile($upload->stored_path);
    $order = Order::where('ref', $request->input('ref'))->first();
    return response()->download($order->invoice_path);
}

// The visitor picks one of the app's own entries by its key, checked against the list.
$guides = ['readme' => 'README.md', 'changes' => 'CHANGELOG.md'];
$pick = $_GET['guide'] ?? '';
if (!array_key_exists($pick, $guides)) {
    $pick = 'readme';
}
$guide = file_get_contents(__DIR__ . '/' . $guides[$pick]);

// Not request data.
$log = file_get_contents($config['log_file']);
unlink(sys_get_temp_dir() . '/app.lock');
