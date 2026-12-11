<?php
// Baseline security headers keep unrelated rules (HDR001) silent.
header("Content-Security-Policy: default-src 'self'");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Strict-Transport-Security: max-age=31536000; includeSubDomains");
?>
{{-- Fixture: safe Blade forms — zero findings expected. --}}
<div>{{ $name }}</div>
<div>{{ $request->input('name') }}</div>
<div>{!! '<b>static</b>' !!}</div>
<div>{!! "<b>x</b>" !!}</div>
<div>{!! 'a' . 'b' !!}</div>
<div>{!! e($request->input('n')) !!}</div>
<div>{!! htmlspecialchars($_GET['n'], ENT_QUOTES) !!}</div>
<div>{!! htmlentities($request->input('n')) !!}</div>
{{-- {!! $request->input('x') !!} --}}
<div>@{!! $request->input('x') !!}</div>
<div>{!! $trustedHtml !!}</div>
