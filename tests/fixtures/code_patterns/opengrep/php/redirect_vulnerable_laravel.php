<?php
// Sample for sf-php-redirect (Laravel, Symfony): must be caught on the marked lines.

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\RedirectResponse;

class LoginController extends Controller
{
    public function store(Request $request)
    {
        return redirect($request->input('next')); // expect: sf-php-redirect
    }

    public function leave(Request $request)
    {
        return redirect()->away($request->query('url')); // expect: sf-php-redirect
    }

    public function back(\Symfony\Component\HttpFoundation\Request $request)
    {
        return new RedirectResponse($request->query->get('back')); // expect: sf-php-redirect
    }

    public function jump(\Symfony\Component\HttpFoundation\Request $request)
    {
        return $this->redirect($request->get('target')); // expect: sf-php-redirect
    }
}
