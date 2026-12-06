<?php
// Careful counterpart of sql_vulnerable.php: escaped values sit inside quotes, a number is made a
// number, and the session entry read here is one the app sets itself after a login.
$conn = mysqli_connect('db', 'app', getenv('DB_PASSWORD'), 'shop');

$name = mysqli_real_escape_string($conn, $_POST['name']);
$rows = mysqli_query($conn, "SELECT * FROM products WHERE name = '$name'");

$id = (int) $_POST['id'];
$one = mysqli_query($conn, "SELECT * FROM products WHERE id = $id");

$page = $_GET['page'];
if (!ctype_digit($page)) {
    exit;
}
$list = mysqli_query($conn, "SELECT * FROM products LIMIT 10 OFFSET $page");

$user = $_SESSION['user_id'];
$mine = mysqli_query($conn, "SELECT * FROM orders WHERE owner = '$user'");
