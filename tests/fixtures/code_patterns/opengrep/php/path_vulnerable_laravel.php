<?php
// Sample for sf-php-path (Laravel): must be caught on the marked lines.

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

class FileController extends Controller
{
    public function show(Request $request)
    {
        return response()->download(storage_path('app/' . $request->input('file'))); // expect: sf-php-path
    }

    public function read(Request $request)
    {
        $text = Storage::get($request->query('path')); // expect: sf-php-path
        $other = Storage::disk('local')->get($request->path_name); // expect: sf-php-path
        return response($text . $other);
    }
}
