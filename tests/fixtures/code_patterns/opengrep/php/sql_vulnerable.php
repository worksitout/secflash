<?php
// Sample for sf-php-sql (plain PHP, mysqli, PDO): must be caught on the marked lines.
$conn = mysqli_connect('localhost', 'app', getenv('DB_PASSWORD'), 'shop');
$pdo = new PDO(getenv('DB_DSN'));

$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM items WHERE id = " . $id); // expect: sf-php-sql
$rows = $pdo->query("SELECT * FROM users WHERE name = '{$_POST['name']}'"); // expect: sf-php-sql
$pdo->exec("DELETE FROM carts WHERE token = '$_COOKIE[cart]'"); // expect: sf-php-sql

// Building the text of a prepared statement from input is still injection.
$stmt = $pdo->prepare("SELECT * FROM items ORDER BY " . $_REQUEST['sort']); // expect: sf-php-sql
$stmt->execute();

$agent = $_SERVER['HTTP_USER_AGENT'];
$conn->query("INSERT INTO hits (agent) VALUES ('$agent')"); // expect: sf-php-sql

// Crosses a function inside this file (--taint-intrafile).
function find_user($pdo, $mail)
{
    return $pdo->query("SELECT * FROM users WHERE mail = '" . $mail . "'"); // expect: sf-php-sql
}

$body = json_decode(file_get_contents('php://input'), true);
$user = find_user($pdo, $body['mail']);

// A regex that finds one digit somewhere doesn't cover the value.
if (!preg_match('/\d/', $_GET['ref'])) {
    echo 'No digit.';
} else {
    $ref = $_GET['ref'];
    mysqli_query($conn, "SELECT * FROM orders WHERE ref = '$ref'"); // expect: sf-php-sql
}
