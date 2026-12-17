# Fixture: clean Python — the scanner must report ZERO findings here.
import logging
import os
import shlex
import subprocess
import hashlib
import secrets
import requests
from flask import Flask, request
from flask_wtf.csrf import CSRFProtect
from functools import wraps

app = Flask(__name__)
CSRFProtect(app)


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp

DB_PASSWORD = os.environ["DB_PASSWORD"]


def login_required(f):
    @wraps(f)
    def decorated(*a, **k):
        # session check happens here
        return f(*a, **k)
    return decorated


@app.route('/admin/panel')
@login_required
def admin_panel():
    return "ok"


def get_user(uid):
    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))


def get_order(oid):
    cursor.execute("SELECT * FROM orders WHERE id = %s", (oid,))


# Issue #903: a scalar cast makes the value inert for SQLI002.
def get_item_cast(request):
    n = int(request.args.get('n'))
    cursor.execute("SELECT * FROM t WHERE id = " + str(n))  # SQLI002-safe: int() cast


@app.route('/run')
def run():
    subprocess.run(["/usr/bin/ping", "-c1", "example.com"], shell=False)
    return "ok"


@app.route('/run-quoted')
def run_quoted():
    # shlex.quote() sanitises the user value (issue #385): no CMD002.
    user = request.args.get("name", "")
    os.system(shlex.quote(user))
    subprocess.run("ls " + shlex.quote(user), shell=True)
    cmd = "ls " + shlex.quote(user)
    os.system(cmd)
    return "ok"


@app.route('/run-fixed')
def run_fixed():
    # A variable holding only a string literal is a fixed command,
    # not user input (issue #391): no CMD002.
    cmd = "ls -la"
    os.system(cmd)
    return "ok"


@app.route('/fetch')
def fetch_url():
    r = requests.get("https://api.example.com/data", timeout=10)
    return r.text


@app.route('/read')
def read():
    return open("/data/static.txt").read()


def make_otp():
    return str(secrets.randbelow(900000) + 100000)


def hash_pw(pw):
    # Argon2/bcrypt in real code; sha256 shown only as non-password demo
    return hashlib.sha256(b"static-pepper" + pw.encode()).hexdigest()


@app.route('/calc')
def calc():
    try:
        return str(float(request.args.get('n', '0')) * 2)
    except ValueError:
        return "bad number", 400


if __name__ == '__main__':
    app.run(host="127.0.0.1")


# --- 2026 expansion: safe counterparts (must stay silent) ---
import re
import yaml
import zipfile
from werkzeug.utils import secure_filename

cfg = yaml.safe_load(text)  # DESER001-safe
cfg2 = yaml.load(text, Loader=yaml.SafeLoader)  # DESER001-safe
import torch
import joblib
import numpy

model = torch.load("model.pt")  # DESER001-safe
clf = joblib.load("clf.pkl")  # DESER001-safe
arr = numpy.load(open("data.npy", "rb"), allow_pickle=False)  # DESER001-safe


def unzip(zf, dest):
    for name in zf.namelist():
        target = os.path.abspath(os.path.join(dest, name))
        root = os.path.abspath(dest)
        if os.path.commonpath([target, root]) == root:
            zf.extract(name, dest)  # ZIP001-safe: path-validated


ALLOWED_EXTENSIONS = {"pdf", "png"}


def allowed_file(name):
    return "." in name and \
        name.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route('/upload', methods=['POST'])
@login_required
def upload():
    f = request.files.get('doc')
    if f and allowed_file(f.filename):  # UPL001-safe: allowlist checked
        f.save('/uploads/' + secure_filename(f.filename))
    return "ok"


DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")  # REDOS001-safe


# re.escape() wraps the user pattern — the safe idiom (REDOS002-safe, issue #160).
def search_users_safe(request):
    pattern = request.args.get("pattern")
    rx = re.compile(re.escape(pattern))
    return [u for u in ["alice", "bob"] if rx.search(u)]


# --- Issue #6: Django / FastAPI taint sources (safe counterparts) ---
# Django: tainted input used only as a query parameter, never in the SQL text.
def django_get_user_safe(request):
    uid = request.GET["id"]
    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))  # SQLI002-safe


# FastAPI: same, via request.query_params.
async def fastapi_get_safe(request):
    name = request.query_params["name"]
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))  # SQLI002-safe


# Django: tainted input passed as a subprocess argument list, no shell.
def django_run_safe(request):
    cmd = request.POST["cmd"]
    subprocess.run(["/usr/bin/echo", cmd], shell=False)  # CMD002-safe


# --- Issue #88: exec()/compile() on literal strings stay clean ---
exec("x = 1")  # EVAL001-safe: literal string, nothing dynamic
compile("x = 1", "<string>", "exec")  # EVAL001-safe: constant source


# --- Issue #85: XSS006 safe counterparts (must stay silent) ---
from django.utils.safestring import mark_safe
from markupsafe import Markup, escape
from jinja2 import Environment
from flask import render_template_string

safe_html = mark_safe("<b>static</b>")  # XSS006-safe: literal string
safe_markup = Markup("<b>static</b>")  # XSS006-safe: literal string


def show_name_safe(request):
    name = request.args.get('name')
    return mark_safe(escape(name))  # XSS006-safe: escaped before mark_safe


# --- Issue #572: LOG002-safe log shapes — %-args, structured field,
# sanitised value and allowlist-validated value stay silent ---
def log_login_safe(request):
    username = request.form["username"]
    logging.info("Login attempt for user: %s", username)  # LOG002-safe: %-args
    logging.info("login", extra={"user": username})  # LOG002-safe: structured field
    safe = username.replace("\n", "")
    logging.info("Login attempt for user: " + safe)  # LOG002-safe: sanitised
    if not re.match(r"^[a-z0-9_]+$", username):
        raise ValueError("bad username")
    logging.info("Login attempt for user: " + username)  # LOG002-safe: validated


def tpl_safe(request):
    name = request.args.get('name')
    return render_template_string("Hello {{ '<b>x</b>'|safe }}", name=name)  # XSS006-safe: literal filtered value


env_safe = Environment(autoescape=True)  # XSS006-safe: escaping on


# --- Issue #89: parameterised Django .raw()/.extra() and SQLAlchemy text() stay clean ---
from sqlalchemy import text


def django_raw_safe(request):
    uid = request.GET["id"]
    users = User.objects.raw("SELECT * FROM users WHERE id = %s", [uid])  # SQLI002-safe
    return users


def django_extra_safe(request):
    uid = request.GET["id"]
    users = User.objects.extra(where=["id = %s"], params=[uid])  # SQLI002-safe
    return users


def sqlalchemy_text_safe(request):
    uid = request.GET["id"]
    q = text("SELECT * FROM users WHERE id = :id").bindparams(id=uid)  # SQLI002-safe
    return q


# --- Issue #161: XPath injection safe forms (XPATH001-safe) ---
from lxml import etree


def xpath_safe(request):
    uid = request.args.get("user")
    tree = etree.parse("users.xml", etree.XMLParser(resolve_entities=False))
    safe = tree.xpath("//user[username/text()='alice']/email/text()")  # XPATH001-safe: literal
    bound = tree.xpath("//user[username/text()=$u]/email/text()", u=uid)  # XPATH001-safe: bound variable
    return safe, bound


# --- Issue #366: EVAL006 safe counterparts (must stay silent) ---
import importlib

mod_json = importlib.import_module("json")  # EVAL006-safe: literal module name
mod_os = __import__("os")  # EVAL006-safe: literal module name


# --- Issue #308: GQL001 safe forms (must stay silent) ---
from gql import gql, Client


def gql_user_safe(request):
    uid = request.args.get('uid')
    query = gql('query ($id: ID!) { user(id: $id) { name } }')
    return client.execute(query, {"id": uid})  # GQL001-safe: parameterised


def gql_user_lit():
    query = gql('query { user(id: 1) { name } }')
    return client.execute(query)  # GQL001-safe: literal document

# --- Issue #484: CRY007 safe counterparts (must stay silent) ---
import bcrypt
import argon2

strong_hash = bcrypt.hashpw(pw_bytes, bcrypt.gensalt(rounds=12))  # CRY007-safe: recommended cost
strong_ph = argon2.PasswordHasher(time_cost=3, memory_cost=65536)  # CRY007-safe: at/above OWASP minimums

# --- Issue #389: a same-named local must not taint the module variable ---
q389 = "SELECT * FROM users WHERE id = 1"  # module-level safe literal


def scope_shadow_389():
    q389 = "SELECT * FROM users WHERE id = " + request.args.get("id")
    return q389


cursor.execute(q389)  # SQLI002-safe: the module q389 is a literal

# --- Issue #571: SEC007 safe counterparts (must stay silent) ---
import requests

headers = {"Authorization": "Bearer " + api_token}
requests.get("https://api.example.com/data", headers=headers, timeout=10)  # SEC007-safe: credential in header, not URL
requests.get("https://api.example.com/data?page=2", timeout=10)  # SEC007-safe: non-sensitive query param
requests.post("https://api.example.com/login", data={"password": pw}, timeout=10)  # SEC007-safe: credential in POST body
# --- Issue #364: MASS001 safe counterparts (must stay silent) ---
def create_user_safe(request):
    user = User(name=request.form["name"], email=request.form["email"])  # MASS001-safe: explicit fields
    return user


def save_form_safe(request):
    form = UserForm(request.POST)
    if form.is_valid():
        form.save()  # MASS001-safe: validated form
    return form


def create_user_literal(request):
    user = User(**{"name": "x"})  # MASS001-safe: literal mapping
    return user


def update_profile_safe(request):
    profile.update({"name": request.json["name"]})  # MASS001-safe: explicit keys
    return profile

# --- Issue #222: sanitized values stay clean ---
raw_name = input()
safe_path = sanitize(raw_name)
open(safe_path)  # clean: sanitize() may validate
escaped_path = escape(raw_name)
open(escaped_path)  # clean: escape() may validate


# --- Issue #723: a literal library path is a fixed dependency, not a risk ---
import ctypes

_lib = ctypes.CDLL("libm.so.6")  # clean: fixed path
ctypes.cdll.LoadLibrary("libc.so.6")  # clean: fixed path
# --- Issue #359: DISP001 safe counterparts (must stay silent) ---
import operator


def dispatch_safe(user, handler):
    name = getattr(user, "display_name")  # DISP001-safe: literal attribute name
    method = getattr(handler, "list_items")  # DISP001-safe: literal attribute name
    return name, method


def set_attr_safe(obj):
    setattr(obj, "display_name", "x")  # DISP001-safe: literal attribute name
    return obj


def dispatch_dunder_safe(obj):
    value = obj.__getattribute__("display_name")  # DISP001-safe: literal name
    obj.__setattr__("display_name", value)  # DISP001-safe: literal name
    get = operator.attrgetter("display_name")  # DISP001-safe: literal name
    return get


def dispatch_literal_named(obj, request):
    # A literal that merely spells a tainted variable's name is inert text.
    method = request.args.get("method")  # tainted
    return getattr(obj, "method")  # DISP001-safe: literal, not the variable


def render_markup_static():
    return Markup("<b>static</b>")  # XSS005-safe: literal string marked safe


def render_markup_escaped(user_input):
    return Markup(escape(user_input))  # XSS005-safe: escaped first


def render_markup_escaped_format(user_input):
    return Markup("<b>{}</b>").format(escape(user_input))  # XSS005-safe: escaped arg


def render_markup_literal_format():
    return Markup("<b>{}</b>").format("static")  # XSS005-safe: literal format arg


def render_markup_commented(user_input):
    # A Markup call on user_input would be XSS005: sink in a comment is inert.
    return "ok"


# --- Issue #916: DOS001-safe bounded Flask body read ---
def upload_bounded(request):
    chunk = request.stream.read(8192)  # DOS001-safe: explicit length
    return chunk


# A request.get_data() call named only in a comment is inert text.
# --- Issue #927: SES001 safe shapes (Django login) ---
def login_with_auth_login(request):
    user = authenticate(request, username=request.POST.get("u"), password=request.POST.get("p"))
    auth.login(request, user)  # SES001-safe: Django rotates the key
    return user


def login_with_cycle_key(request):
    user = authenticate(request, username=request.POST.get("u"), password=request.POST.get("p"))
    request.session.cycle_key()  # SES001-safe: rotate before the write
    request.session["user_id"] = user.id
    return user


def login_commented_write(request):
    user = authenticate(request, username=request.POST.get("u"), password=request.POST.get("p"))
    # request.session["user_id"] = user.id  # SES001-safe: comment is inert
    return user


def store_display_preference(request):
    # No authenticate() in this function: an ordinary session write.
    request.session["theme"] = "dark"  # SES001-safe
    return request


# --- Post-quantum safe counterparts (must stay silent) ---
def pqc_safe_keys():
    kem = "ML-KEM-768"  # CRY008/CRY009-safe: FIPS 203
    sig = "ML-DSA-65"  # CRY010-safe: FIPS 204
    hybrid = "X25519+ML-KEM-768"  # hybrid key establishment
    cipher_name = "aes-256-gcm"  # CRY011-safe: 256-bit key
    return kem, sig, hybrid, cipher_name

# --- Issue #369: TLS006 safe counterparts (must stay silent) ---
import smtplib

tls_server = smtplib.SMTP("smtp.example.com", 587)
tls_server.starttls()
tls_server.login(user, password)
tls_server.sendmail(sender, recipient, message)

ssl_server = smtplib.SMTP_SSL("smtp.example.com", 465)
ssl_server.login(user, password)
ssl_server.sendmail(sender, recipient, message)

# --- CMD002-safe: list-form check_call, literal/quoted getoutput ---
def run_more_safe(request):
    user = request.args.get("name", "")
    subprocess.check_call(["/usr/bin/ls", user])
    subprocess.getoutput("ls -la")
    subprocess.getoutput("ls " + shlex.quote(user))
    subprocess.getstatusoutput("ls " + shlex.quote(user))


# --- Issue #1078: TMO001-safe gunicorn timeout ---
def serve_safe():
    subprocess.run(["gunicorn", "--timeout", "30", "app:app"])


NOTE = "gunicorn --timeout 0 would disable the worker timeout"
# subprocess.run(["gunicorn", "--timeout", "0", "app:app"])

# --- Issue #390: a literal allowlist with an exiting rejection branch ---
def run_allowed(user):
    if user not in ("ls", "pwd"):
        raise SystemExit("command not allowed")
    os.system(user)  # CMD002-safe: membership guard exits on anything else

# --- Issue #1140: GQL002-safe GraphQLView registrations ---
app.add_url_rule('/graphql', view_func=GraphQLView.as_view('graphql', schema=schema, graphiql=False))
urlpatterns = [path('graphql/', GraphQLView.as_view(schema=schema))]
debug_view = GraphQLView.as_view('graphql', schema=schema, graphiql=app.debug)
django_view = GraphQLView.as_view(graphiql=settings.DEBUG)
# GraphQLView.as_view('graphql', schema=schema, graphiql=True)
GRAPHIQL_NOTE = "GraphQLView.as_view(graphiql=True) would ship the IDE"

# --- Issue #1183: HOST001-safe ALLOWED_HOSTS shapes ---
ALLOWED_HOSTS = ["example.com", "www.example.com", ".example.com"]
ALLOWED_HOSTS = []
# ALLOWED_HOSTS = ['*'] would disable Host-header validation: inert here.
HOSTS_NOTE = "ALLOWED_HOSTS = ['*'] is the dangerous shape"
