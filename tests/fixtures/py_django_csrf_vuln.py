# Fixture: Django view with the CSRF check switched off (issue #971).
# The same view builds SQL by formatting, so the file trips the
# critical/high gate every vulnerable fixture is expected to trip.
from django.views.decorators.csrf import csrf_exempt


@csrf_exempt
def transfer(request):
    amount = request.POST["amount"]
    cursor.execute("UPDATE accounts SET balance = balance - %s" % amount)  # SQLI002
    move_money(request.POST["to"], amount)  # CSRF002
