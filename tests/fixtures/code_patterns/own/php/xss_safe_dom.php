<?php
// Careful version: the script writes its own text, and puts the address in as text, not HTML.
// A file name from an upload is printed only inside the branch that checked its ending.
$page = <<<HTML
<form method="GET">
  <select name="lang" id="lang">
    <script>
      var picked = document.location.href.substring(document.location.href.indexOf("lang=") + 5);
      document.write("<option value='en'>English</option>");
      document.getElementById("chosen").textContent = picked;
      document.write("<option>" + encodeURIComponent(picked) + "</option>");
    </script>
  </select>
</form>
HTML;
echo $page;

$name = $_FILES['photo']['name'];
$ending = substr($name, strrpos($name, '.') + 1);
$stored = bin2hex(random_bytes(8)) . '.' . $ending;
if (strtolower($ending) == 'jpg' || strtolower($ending) == 'png') {
    $html .= "<p><a href='uploads/{$stored}'>{$stored}</a> saved</p>";
}
