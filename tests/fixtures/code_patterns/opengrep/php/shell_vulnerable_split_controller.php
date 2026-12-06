<?php
// Sample for sf-php-shell, first half of a two-file case (plain PHP): the query value is read
// here and handed on. The command runs in shell_vulnerable_split_service.php, where it must be
// caught.
namespace Shop\Tools;

require_once __DIR__ . '/shell_vulnerable_split_service.php';

use Shop\Tools\Net\HostCheck;

HostCheck::ping($_GET['host']);
