<?php
// Sample for own-php-xss in a page's own script: the address bar is written into the page.
$page = <<<HTML
<form method="GET">
  <select name="lang">
    <script>
      if (document.location.href.indexOf("lang=") >= 0) {
        var picked = document.location.href.substring(document.location.href.indexOf("lang=") + 5);
        document.write("<option value='" + picked + "'>" + picked + "</option>"); // expect: own-php-xss
      }
      document.write("<option value='en'>English</option>");
    </script>
  </select>
</form>
HTML;
echo $page;
