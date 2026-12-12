# Fixture: safe Django CSRF shapes (issue #971)
from django.views.decorators.csrf import csrf_protect


@csrf_protect
def transfer_protected(request):
    move_money(request.POST["to"], request.POST["amount"])
    return HttpResponse("ok")


def transfer_default(request):
    # CsrfViewMiddleware protects this view already; no decorator needed.
    move_money(request.POST["to"], request.POST["amount"])
    return HttpResponse("ok")


def transfer_commented(request):
    # @csrf_exempt here would disable the token check: inert in a comment.
    move_money(request.POST["to"], request.POST["amount"])
    return HttpResponse("ok")
