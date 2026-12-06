{{-- Sample for own-php-xss in a Blade view: request data printed with {!! !!}, which skips
     Blade's escaping. --}}
<h1>{!! request('title') !!}</h1> {{-- expect: own-php-xss --}}
<p>{!! $request->input('bio') !!}</p> {{-- expect: own-php-xss --}}
<textarea name="body">{!! old('body') !!}</textarea> {{-- expect: own-php-xss --}}
<p>{!! 'You searched for ' . $_GET['q'] !!}</p> {{-- expect: own-php-xss --}}
