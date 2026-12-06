<?php
// Sample for sf-php-shell: must stay quiet. Values are escaped, numbers, or a list of arguments.
$file = escapeshellarg($_GET['file']);
exec("convert $file out.png", $output);
system('ping -c 1 ' . escapeshellarg($_POST['host']));
$seconds = intval($_GET['seconds']);
shell_exec("sleep $seconds");
$proc = proc_open(['tar', 'xf', $_FILES['archive']['name']], [], $pipes);
$archive = $_FILES['archive']['tmp_name'];
exec("unzip -l " . $archive);

// Each part checked as a number, then the value put back together from the parts.
$parts = explode('.', $_POST['ip']);
if (count($parts) === 4 && is_numeric($parts[0]) && is_numeric($parts[1]) && is_numeric($parts[2]) && is_numeric($parts[3])) {
    $ip = $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.' . $parts[3];
    $reply = shell_exec('ping -c 4 ' . $ip);
}

// The same check as one condition among others, the value read into a variable that is rebuilt
// from the checked parts, one call per system in branches of their own, and an else for a value
// that is not an address.
if (isset($_POST['go'])) {
    $host = $_REQUEST['host'];
    $host = stripslashes($host);
    $pieces = explode('.', $host);
    if ((is_numeric($pieces[0])) && (is_numeric($pieces[1])) && (is_numeric($pieces[2])) && (is_numeric($pieces[3])) && (sizeof($pieces) == 4)) {
        $host = $pieces[0] . '.' . $pieces[1] . '.' . $pieces[2] . '.' . $pieces[3];
        if (stristr(php_uname('s'), 'Windows NT')) {
            $out = shell_exec('ping -n 1 ' . $host);
        }
        else {
            $out = shell_exec('ping -c 1 ' . $host);
        }
        $seen[] = $out;
    }
    else {
        $seen[] = 'not an address';
    }
}

// Not request data.
$dir = __DIR__ . '/cache';
$listing = `ls $dir`;
passthru('uptime');
