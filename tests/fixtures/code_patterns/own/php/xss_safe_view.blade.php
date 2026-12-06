{{-- Careful version: {{ }} escapes; {!! !!} only prints the app's own HTML or cleaned text. --}}
<h1>{{ request('title') }}</h1>
<p>{{ $request->input('bio') }}</p>
<textarea name="body">{{ old('body') }}</textarea>
<div>{!! $page->html !!}</div>
<div>{!! clean(old('body')) !!}</div>
<p>{!! e(request('q')) !!}</p>
<p>{!! __('search.none_html') !!}</p>
