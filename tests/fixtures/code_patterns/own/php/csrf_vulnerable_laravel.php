<?php
// Sample for own-php-csrf (Laravel): routes that change data are left out of the CSRF check.
namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as Middleware;

class VerifyCsrfToken extends Middleware
{
    protected $except = [ // expect: own-php-csrf
        'account/*',
        'stripe/webhook',
    ];
}
