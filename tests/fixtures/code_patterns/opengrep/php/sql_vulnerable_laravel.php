<?php
// Sample for sf-php-sql (Laravel): must be caught on the marked lines.

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function index(Request $request)
    {
        $name = $request->input('name');
        $rows = DB::select("select * from users where name = '$name'"); // expect: sf-php-sql
        $users = User::whereRaw("role = '" . $request->role . "'")->get(); // expect: sf-php-sql
        $sorted = User::query()->orderByRaw($request->query('sort'))->get(); // expect: sf-php-sql
        $total = DB::table('users')
            ->select(DB::raw('count(*) as ' . request('alias'))) // expect: sf-php-sql
            ->first();
        return view('users', compact('rows', 'users', 'sorted', 'total'));
    }
}
