<?php
// Sample for sf-php-sql: must stay quiet. Values are bound, escaped, numbers, or checked first.
$conn = mysqli_connect('localhost', 'app', getenv('DB_PASSWORD'), 'shop');
$pdo = new PDO(getenv('DB_DSN'));

$stmt = $pdo->prepare('SELECT * FROM items WHERE id = ?');
$stmt->execute([$_GET['id']]);

$id = intval($_GET['id']);
$result = mysqli_query($conn, "SELECT * FROM items WHERE id = $id");
$page = (int) $_GET['page'];
$rows = $pdo->query("SELECT * FROM items LIMIT 20 OFFSET " . $page * 20);

$name = mysqli_real_escape_string($conn, $_POST['name']);
mysqli_query($conn, "SELECT * FROM users WHERE name = '$name'");
$quoted = $pdo->quote($_POST['name']);
$pdo->query("SELECT * FROM users WHERE name = $quoted");

// An allow-list check on a variable.
$sort = $_GET['sort'];
if (!in_array($sort, ['name', 'price'], true)) {
    $sort = 'name';
}
$pdo->query("SELECT * FROM items ORDER BY $sort");

// Refused unless the whole value is digits; used only in the branch where it is.
if (!preg_match('/^\d+$/', $_GET['user_id'])) {
    echo 'Not a user id.';
} else {
    $uid = $_GET['user_id'];
    mysqli_query($conn, "SELECT name FROM users WHERE user_id = '$uid'");
}

// Not request data.
$table = $config['table'];
$host = $_SERVER['SERVER_NAME'];
$pdo->query("SELECT * FROM $table WHERE host = '$host'");
