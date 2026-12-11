{{-- Fixture: unescaped Blade output of user input — XSS005 must fire. --}}
<div>{!! $request->input('name') !!}</div> <!-- XSS005: request input -->
<div>{!! $request->query('page') !!}</div> <!-- XSS005: request query -->
<div>{!! $request->get('q') !!}</div> <!-- XSS005: request get -->
<div>{!! $request->post('comment') !!}</div> <!-- XSS005: request post -->
<div>{!! $request->cookie('pref') !!}</div> <!-- XSS005: request cookie -->
<div>{!! $request->header('X-Forwarded-Host') !!}</div> <!-- XSS005: request header -->
<div>{!! $request->name !!}</div> <!-- XSS005: request property -->
<div>{!! $_GET['q'] !!}</div> <!-- XSS005: superglobal -->
<div>{!! $_POST['comment'] !!}</div> <!-- XSS005: superglobal -->
<div>{!! $_REQUEST['q'] !!}</div> <!-- XSS005: superglobal -->
<div>{!! $_COOKIE['pref'] !!}</div> <!-- XSS005: superglobal -->
<div>{!! $_SERVER['HTTP_REFERER'] !!}</div> <!-- XSS005: attacker-influenced $_SERVER key -->
<div>{!! request('q') !!}</div> <!-- XSS005: request() helper -->
<div>{!! request()->input('q') !!}</div> <!-- XSS005: request()->input() -->
<div>{!! Request::input('q') !!}</div> <!-- XSS005: Request facade -->
<div>{!! Input::get('q') !!}</div> <!-- XSS005: Input facade -->
<div>{!! Route::input('user') !!}</div> <!-- XSS005: Route::input -->
<div>{!! strip_tags($request->input('bio')) !!}</div> <!-- XSS005: strip_tags is not an escaper -->
<?php $bladeName = $_GET['name']; ?>
<div>{!! $bladeName !!}</div> <!-- XSS005: tainted variable -->
<div>{!! "<p>$bladeName</p>" !!}</div> <!-- XSS005: tainted interpolation -->
