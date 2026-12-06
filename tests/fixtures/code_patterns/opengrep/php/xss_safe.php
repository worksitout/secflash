<?php
// Sample for sf-php-xss: must stay quiet. Values are escaped, encoded or numbers.
echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
echo "<h1>Results for " . htmlentities($_GET['q']) . "</h1>";
echo "<p>Page " . intval($_GET['page']) . "</p>";
echo json_encode(['q' => $_GET['q']]);
echo '<a href="/search?q=' . urlencode($_GET['q']) . '">again</a>';
echo isset($_GET['debug']) ? 'debug on' : 'debug off';
echo $_GET['tab'] === 'new' ? 'New items' : 'All items';
print count($_POST['items']);
$title = $settings['title'];
echo "<title>$title</title>";
?>
<input name="q" value="<?= htmlspecialchars($_GET['q']) ?>">
<p><?php echo strip_tags($_POST['note']); ?></p>
