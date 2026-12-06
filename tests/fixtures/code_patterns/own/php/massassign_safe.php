<?php
// Careful version: only checked fields are written.
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AccountController
{
    public function store(Request $request)
    {
        $data = $request->validate(['name' => 'required', 'email' => 'required|email']);
        return Account::create($data);
    }

    public function update(Request $request, Account $account)
    {
        $account->update($request->only(['name', 'email']));
        return $account;
    }
}
