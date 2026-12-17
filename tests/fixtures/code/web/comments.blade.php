<div>{!! $comment->body !!}</div>
<div>{{ $comment->body }}</div>
<div>{!! e($comment->body) !!}</div>
<div>{!! nl2br(e($comment->body)) !!}</div>
<div>@{!! shown_literally !!}</div>
{{-- {!! $old !!} --}}
<div>{!! request('q') !!}</div>
<br>{!! '&nbsp;' !!}
