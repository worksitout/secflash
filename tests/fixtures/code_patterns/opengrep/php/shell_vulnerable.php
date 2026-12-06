<?php
// Sample for sf-php-shell (plain PHP): must be caught on the marked lines.
$file = $_GET['file'];
exec("convert " . $file . " out.png", $output); // expect: sf-php-shell
system("ping -c 1 {$_POST['host']}"); // expect: sf-php-shell
$listing = shell_exec('ls ' . $_GET['dir']); // expect: sf-php-shell
passthru("cat logs/$_GET[log]"); // expect: sf-php-shell
$handle = popen("grep " . $_REQUEST['q'] . " app.log", 'r'); // expect: sf-php-shell
$whois = `whois {$_GET['domain']}`; // expect: sf-php-shell
$proc = proc_open("tar xf " . $_FILES['archive']['name'], [], $pipes); // expect: sf-php-shell

// The parts were checked, but the command takes the whole value as it came.
$octets = explode('.', $_POST['addr']);
if (is_numeric($octets[0])) {
    $first = $octets[0];
}
shell_exec('ping -c 4 ' . $_POST['addr']); // expect: sf-php-shell
