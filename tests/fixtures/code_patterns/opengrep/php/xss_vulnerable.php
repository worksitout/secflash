<?php
// Sample for sf-php-xss (plain PHP): must be caught on the marked lines.
echo $_GET['name']; // expect: sf-php-xss
echo "<h1>Results for " . $_GET['q'] . "</h1>"; // expect: sf-php-xss
echo "<p>Hello $_POST[name]</p>"; // expect: sf-php-xss
print $_COOKIE['theme']; // expect: sf-php-xss
$message = $_REQUEST['message'];
printf('<div class="note">%s</div>', $message); // expect: sf-php-xss
?>
<form action="<?php echo $_SERVER['PHP_SELF']; ?>" method="post"> <!-- expect: sf-php-xss -->
  <input name="q" value="<?= $_GET['q'] ?>"> <!-- expect: sf-php-xss -->
</form>
