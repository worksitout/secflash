<?php
// Sample for the own-php-massassign rules: a model with no guarded fields, filled from a request.
namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;

class Account extends Model
{
    protected $guarded = []; // expect: own-php-unguarded
}

class AccountController
{
    public function store(Request $request)
    {
        return Account::create($request->all()); // expect: own-php-massassign
    }

    public function update(Request $request, Account $account)
    {
        $account->forceFill($request->all())->save(); // expect: own-php-massassign
        return $account;
    }

    public function note(Request $request)
    {
        return Note::create($request->all()); // expect: own-php-massassign-fillable
    }
}
