<?php
// Fills the session entry that sql_vulnerable.php puts into SQL: straight from a form.
session_start();
if (isset($_POST['uid'])) {
    $_SESSION['uid'] = $_POST['uid'];
}
