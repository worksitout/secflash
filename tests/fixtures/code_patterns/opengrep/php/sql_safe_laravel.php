<?php
// Sample for sf-php-sql (Laravel, Symfony): must stay quiet. The builder binds the values.

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function index(Request $request)
    {
        $rows = DB::select('select * from users where name = ?', [$request->input('name')]);
        $users = User::where('role', $request->role)->get();
        $raw = User::whereRaw('age > ?', [$request->input('age')])->get();
        $mine = DB::table('orders')->where('user_id', $request->user()->id)->get();
        $owner = $request->user();
        $own = DB::select("select * from orders where user_id = " . $owner->id);
        $lang = $request->session()->get('lang');
        $texts = DB::select("select * from texts where lang = '$lang'");
        $count = DB::select('select * from users limit ' . $request->integer('limit'));
        return view('users', compact('rows', 'users', 'raw', 'mine', 'own', 'texts', 'count'));
    }

    public function show(\Symfony\Component\HttpFoundation\Request $request, $db)
    {
        return $db->executeQuery('SELECT * FROM orders WHERE status = ?', [$request->query->get('status')]);
    }
}
