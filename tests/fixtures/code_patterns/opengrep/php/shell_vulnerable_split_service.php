<?php
// Sample for sf-php-shell, second half of a two-file case: nothing here reads a visitor's
// input. The host comes from shell_vulnerable_split_controller.php, and the marked line must be
// caught.
namespace Shop\Tools\Net;

class HostCheck
{
    public static function ping($host)
    {
        return shell_exec('ping -c 1 ' . $host); // expect: sf-php-shell
    }
}
