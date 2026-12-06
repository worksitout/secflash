<?php
// Sample for own-php-sql: the escape function only helps inside quotes, and a session entry that
// another file fills from a form (sql_vulnerable_session.php) is request data too.
$conn = mysqli_connect('db', 'app', getenv('DB_PASSWORD'), 'shop');

$id = mysqli_real_escape_string($conn, $_POST['id']);
$query = "SELECT name FROM products WHERE id = $id;"; // expect: own-php-sql
$result = mysqli_query($conn, $query);

$owner = $_SESSION['uid'];
$rows = mysqli_query($conn, "SELECT * FROM orders WHERE owner = '$owner'"); // expect: own-php-sql
