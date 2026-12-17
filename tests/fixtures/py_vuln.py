# Fixture: vulnerable Python (intentionally insecure — scanner must flag)
import os
import subprocess
import hashlib
import random
import requests
from flask import Flask, request

app = Flask(__name__)

DB_PASSWORD = "s3cr3t-p@ssw0rd-2024"  # SEC002


def get_user(uid):
    q = f"SELECT * FROM users WHERE id = {uid}"  # SQLI002 via formatted var
    cursor.execute(q)


def get_order(oid):
    cursor.execute("SELECT * FROM orders WHERE id = %s" % oid)  # SQLI002 % format


@app.route('/run')
def run():
    cmd = request.args.get('cmd')  # tainted
    os.system("ping -c1 " + cmd)  # CMD002 critical (tainted)
    return "ok"


@app.route('/convert')
def convert():
    src = request.args.get('src')  # tainted
    subprocess.run("convert " + src + " out.png", shell=True)  # CMD002


@app.route('/fetch')
def fetch_url():
    url = request.args.get('url')  # tainted
    r = requests.get(url, verify=False)  # SSRF001 + TLS001
    return r.text


@app.route('/read')
def read():
    name = request.args.get('file')  # tainted
    return open('/data/' + name).read()  # PATH001 (tainted)


@app.route('/calc')
def calc():
    expr = request.args.get('expr')  # tainted
    return str(eval(expr))  # EVAL001 critical (tainted)


@app.route('/run')
def run():
    code = request.args.get('c')  # tainted
    exec(code)  # EVAL001 (issue #88)


@app.route('/compile')
def compile_code():
    code = request.args.get('code')  # tainted
    return compile(code, '<s>', 'eval')  # EVAL001 (issue #88)


def make_otp():
    return str(random.randint(100000, 999999))  # RAND002


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # CRY001 password hash


def hash_password_sha1(password):
    return hashlib.sha1(password.encode()).hexdigest()  # CRY002 password hash


def hash_password_sha256(password):
    return hashlib.sha256(password.encode()).hexdigest()  # CRY006 password hash


def hash_password_sha512(password):
    return hashlib.sha512(password.encode()).hexdigest()  # CRY006 password hash


@app.route('/admin/panel')
def admin_panel():  # vuln: no access control here
    return "secret admin stuff"


if __name__ == '__main__':
    app.run(debug=True)  # DBG001


# --- 2026 expansion: new-rule coverage ---
import pickle
import shelve
import yaml
import zipfile
import ssl
import re
import ldap
import xml.dom.minidom
import jwt
from flask import redirect
from pymongo import MongoClient

blob = pickle.loads(data)  # DESER001
cfg = yaml.load(text)  # DESER001 (no SafeLoader)
db = shelve.open(user_path)  # DESER001

zipfile.ZipFile(f).extractall('/tmp/out')  # ZIP001

users = MongoClient().db.users


@app.route('/find')
def find():
    return str(users.find_one({"user": request.args.get('u')}))  # NOSQL001


@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['doc']  # UPL001
    f.save('/uploads/' + f.filename)
    return "saved"


@app.route('/go')
def go():
    return redirect(request.args.get('next'))  # REDIR001


payload = jwt.decode(tok, "secret", algorithms=["none"])  # JWT002

ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # TLS002

cipher = AES.new(key, AES.MODE_ECB)  # CRY005

iv = b'0123456789abcdef'  # CRY004
cipher = DES.new(key, DES.MODE_CBC, iv)  # CRY003


def log_attempt(token):
    app.logger.info("login token: " + token)  # LOG001


# --- Issue #572: LOG002 log injection via unsanitised user input ---
def log_login_attempt(request):
    username = request.form["username"]  # tainted
    logging.info("Login attempt for user: " + username)  # LOG002 (concatenation)
    logging.info(f"Login attempt for user: {username}")  # LOG002 (f-string)


def log_user_input(request):
    username = request.form["username"]  # tainted
    app.logger.info("Login attempt for user: " + username)  # LOG002
    app.logger.info(f"Login attempt for user: {username}")  # LOG002


def ldap_lookup(user):
    return conn.search_s('dc=example,dc=com', ldap.SCOPE_SUBTREE, "(uid=" + user + ")")  # LDAP001


EMAIL_RE = re.compile(r"(a+)+$")  # REDOS001


# --- Issue #160: REDOS002 ported to Python (re.* built from user input) ---
def search_users(request):
    pattern = request.args.get("pattern")  # tainted
    rx = re.compile(pattern)  # REDOS002 (tainted)
    return [u for u in ["alice", "bob"] if rx.search(u)]


def find_text(request):
    # re.search() takes the same shape (verified against the issue repro);
    # spelled re.match() here because this file is LDAP-gated and
    # LDAP001's generic .search() sink would also fire on re.search().
    user_pat = request.form["pat"]  # tainted
    m = re.match(user_pat, "some text here")  # REDOS002 (tainted)
    return m


def find_text_concat(request):
    q = request.args.get("q")  # tainted
    rx = re.compile("^" + q + "$")  # REDOS002 (concatenated)
    rx2 = re.compile(f"^{q}$")  # REDOS002 (interpolated)
    return rx, rx2


doc = xml.dom.minidom.parseString(xml_data)  # XXE001


# --- Issue #6: Django / FastAPI taint sources ---
# Django: request.GET flows into a SQL query (taint-annotated finding).
def django_get_user(request):
    duser_id = request.GET["id"]  # tainted (Django)
    cursor.execute("SELECT * FROM users WHERE id = %s" % duser_id)  # SQLI002 (tainted)


# Django: request.GET used directly in the sink call (1-hop taint).
def django_get_user_direct(request):
    cursor.execute("SELECT * FROM users WHERE id IN (%s)" % request.GET["id"])  # SQLI002 (tainted)


# Django: request.POST flows into a shell command.
def django_run(request):
    dcmd = request.POST["cmd"]  # tainted (Django)
    os.system("ping -c1 " + dcmd)  # CMD002 critical (tainted)


# FastAPI: request.query_params flows into a shell command.
async def fastapi_run(request):
    fname = request.query_params["name"]  # tainted (FastAPI)
    os.system("echo " + fname)  # CMD002 critical (tainted)


# FastAPI: await request.json() flows into a SQL query.
async def fastapi_search(request):
    body = await request.json()  # tainted (FastAPI)
    cursor.execute("SELECT * FROM items WHERE sku = %s" % body["sku"])  # SQLI002 (tainted)


# --- Issue #96: cross-language secret fixtures ---
API_KEY = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1"  # SEC001

# --- Issue #97: ERR001 exception details leaked to the client ---
import traceback


@app.route('/error')
def show_error():
    try:
        risky()
    except Exception:
        return traceback.format_exc()  # ERR001


# --- Issue #85: XSS006 — Python template escaping bypasses ---
from django.utils.safestring import mark_safe
from markupsafe import Markup
from jinja2 import Environment
from flask import render_template_string


def hello(request):
    return mark_safe(request.GET['q'])  # XSS006 (tainted)


def welcome(request):
    name = request.GET['name']  # tainted (Django)
    return Markup(f"<b>{name}</b>")  # XSS006 (interpolated)


@app.route('/shout')
def shout():
    q = request.args.get('q')  # tainted
    return mark_safe("<b>" + q + "</b>")  # XSS006 (concatenated)


@app.route('/greet')
def greet():
    name = request.args.get('name')  # tainted
    html = "<b>" + name + "</b>"
    return mark_safe(html)  # XSS006 (non-literal variable)


@app.route('/tpl')
def tpl():
    name = request.args.get('name')  # tainted
    return render_template_string("Hello {{ name|safe }}", name=name)  # XSS006 (|safe)


env = Environment(autoescape=False)  # XSS006 (autoescape off)


# --- Issue #89: Django .raw()/.extra() and SQLAlchemy text() SQLi ---
from sqlalchemy import text


def django_raw_vuln(request):
    name = request.GET["name"]  # tainted (Django)
    users = User.objects.raw("SELECT * FROM users WHERE name = '%s'" % name)  # SQLI002 % format
    return users


def django_extra_vuln(request):
    name = request.GET["name"]  # tainted (Django)
    users = User.objects.extra(where=["name = '%s'" % name])  # SQLI002 % format
    return users


def sqlalchemy_text_vuln(request):
    name = request.GET["name"]  # tainted (Django)
    q = text(f"SELECT * FROM users WHERE name = '{name}'")  # SQLI002 f-string
    return q


# --- Issue #261: variable-mediated SQLI002 ---
def get_user_by_name(username):
    query = "SELECT * FROM users WHERE username = '%s'" % username
    cursor.execute(query)  # SQLI002 via % formatted var


# --- Issue #161: XPath injection (XPATH001) ---
from lxml import etree


def xpath_vuln(request):
    username = request.args.get("user")  # tainted
    tree = etree.parse("users.xml", etree.XMLParser(resolve_entities=False))
    result = tree.xpath("//user[name='" + username + "']/email")  # XPATH001 NOSONAR
    return result


# --- Issue #366: EVAL006 — Python dynamic import of user-controlled module ---
import importlib


@app.route('/load')
def load_plugin(request):
    name = request.args.get("mod")  # tainted
    mod = importlib.import_module(name)  # EVAL006 (tainted)
    cls = __import__(name)  # EVAL006 (tainted)
    return mod, cls

# --- Issue #372: positive fixtures for rules that never fired on any fixture ---
import paramiko

ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # SSH001


def check_login(user):
    assert user.is_authenticated  # ASSERT001

# --- Issue #497: CLEAR001 cleartext FTP (was Ruby-only) ---
import ftplib

ftp = ftplib.FTP('ftp.example.com')  # CLEAR001

# --- Issue #308: GQL001 — GraphQL query built from user input ---
from gql import gql, Client


@app.route('/gql-user')
def gql_user():
    uid = request.args.get('uid')  # tainted
    query = gql(f'query {{ user(id: "{uid}") {{ name }} }}')  # GQL001 (f-string query)
    return client.execute(query)  # GQL001 (tainted document)


@app.route('/gql-user-safe')
def gql_user_safe():
    uid = request.args.get('uid')  # tainted
    query = gql('query ($id: ID!) { user(id: $id) { name } }')
    return client.execute(query, {"id": uid})  # clean — parameterised


@app.route('/gql-user-lit')
def gql_user_lit():
    query = gql('query { user(id: 1) { name } }')
    return client.execute(query)  # clean — literal document

# --- Issue #484: CRY007 weak bcrypt/argon2 cost factor ---
import bcrypt
import argon2

h = bcrypt.hashpw(b"hunter2", bcrypt.gensalt(rounds=4))  # CRY007
ph = argon2.PasswordHasher(time_cost=1)  # CRY007

# --- Issue #498: EXC001 swallowed exceptions (Python) ---


def swallow_errors():
    # EXC001: exception swallowed (except: pass)
    try:
        risky()
    except Exception:
        pass

    # EXC001: exception swallowed (named, except: pass)
    try:
        risky()
    except Exception as exc:
        pass

    # EXC001: exception swallowed (bare except: pass)
    try:
        risky()
    except:
        pass

# SEC006: a provider token in a known leaked format
leaked_provider_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

# --- Issue #389: `global` assignment DOES taint the module variable ---
import sys

cmd389 = "safe"


def set_cmd_389():
    global cmd389
    cmd389 = sys.argv[1]


os.system(cmd389)  # CMD002 critical (tainted via global)
# --- Issue #571: SEC007 credential in URL query string ---
import requests

api_key = "sk-live-9f2c4a7d1e5b8a3c6d0f2a4b6"
url = "https://api.example.com/data?api_key=" + api_key
requests.get(url, timeout=10)  # SEC007 (variable: sensitive param in query string)

token = request.args.get("token")  # tainted
requests.get("https://api.example.com/data?token=" + token, timeout=10)  # SEC007 (taint shape)
requests.get("https://api.example.com/data?password=hunter2", timeout=10)  # SEC007 (literal shape)
# --- Issue #364: MASS001 ported to Python (model built from raw request data) ---
def create_user(request):
    user = User(**request.form.to_dict())  # MASS001
    return user


def update_profile(request):
    profile.update(request.json)  # MASS001
    return profile


def create_account(request):
    account = Account.objects.create(**request.POST)  # MASS001
    return account


def create_member(request):
    data = request.data  # tainted
    member = Member(**data)  # MASS001 (tainted var)
    return member

# --- Issue #222: taint flows through derived expressions ---
user_input = input()
built_path = "/data/" + user_input
open(built_path)  # PATH001
stripped_path = user_input.strip()
open(stripped_path)  # PATH001
built_url = "https://api.example.com/" + user_input
requests.get(built_url, timeout=10)  # SSRF001
acc_path = "/data/"
acc_path += user_input
open(acc_path)  # PATH001
chosen_path = user_input if True else "safe"
open(chosen_path)  # PATH001
holder = {"k": user_input}
open(holder["k"])  # PATH001
user_items = [user_input]
open(user_items[0])  # PATH001
fbuilt_path = f"/data/{user_input}"
open(fbuilt_path)  # PATH001
req_args = request.args
aliased = req_args.get("x")
open(aliased)  # PATH001


# --- Issue #723: LIB001 — native library loaded from a user-controlled path ---
import ctypes

ctypes.CDLL(request.args.get("lib"))  # LIB001
user_lib = request.form["lib"]  # tainted
ctypes.cdll.LoadLibrary(user_lib)  # LIB001
# --- Issue #359: DISP001 ported to Python (getattr / setattr on user input) ---
import operator


@app.route('/dispatch')
def dispatch(request):
    method = request.args.get("method")  # tainted
    result = getattr(obj, method)()  # DISP001 (tainted var)
    return result


@app.route('/set-attr')
def set_attr(request):
    setattr(obj, request.args.get("attr"), value)  # DISP001 (direct source)
    return "ok"


def dispatch_dynamic(request):
    method = request.args.get("method")  # tainted
    result = getattr(obj, "run_" + method)()  # DISP001 (concatenated)
    fn = getattr(obj, f"do_{method}")  # DISP001 (interpolated)
    return result, fn


def dispatch_dunder(request):
    method = request.args.get("method")  # tainted
    obj.__getattribute__(method)  # DISP001
    obj.__setattr__(method, 1)  # DISP001
    get = operator.attrgetter(method)  # DISP001
    return get


def render_markup_formatted(user_input):
    return Markup("<b>{}</b>").format(user_input)  # XSS005 (formatted user data)


def render_markup_concat(request):
    name = request.args.get("name")  # tainted
    return Markup("<h1>" + name + "</h1>")  # XSS005 (dynamic concatenation)


def render_markup_fstring(request):
    return Markup(f"<p>{request.args.get('q')}</p>")  # XSS005 (f-string)


def render_markup_direct(user_input):
    return markupsafe.Markup(user_input)  # XSS005 (tainted argument)


# --- Issue #916: DOS001 ported to Python (Flask body read, no cap) ---
def upload_unbounded(request):
    data = request.get_data()  # DOS001
    return len(data)


def upload_stream_unbounded(request):
    return request.stream.read()  # DOS001


def upload_data_unbounded(request):
    return request.data  # DOS001

# --- Issue #927: SES001 ported to Python (Django session fixation) ---
def login_view(request):
    user = authenticate(request, username=request.POST["u"], password=request.POST["p"])
    request.session["user_id"] = user.id  # SES001
    return user


def login_view_two_step(request):
    user = authenticate(request, username=request.POST["u"], password=request.POST["p"])
    if user is not None:
        request.session["_auth_user_id"] = str(user.pk)  # SES001
    return user


# --- Post-quantum migration: quantum-vulnerable crypto ---
def pqc_vuln_keys():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # CRY008
    ec_key = ec.generate_private_key(ec.SECP256R1())  # CRY009
    dh_params = dh.generate_parameters(generator=2, key_size=2048)  # CRY010
    cipher_name = "aes-128-gcm"  # CRY011
    return rsa_key, ec_key, dh_params, cipher_name

# --- Issue #369: TLS006 SMTP without TLS (no .starttls()) ---
import smtplib

server = smtplib.SMTP("smtp.example.com", 587)  # TLS006
server.login(user, password)
server.sendmail(sender, recipient, message)

# --- CMD002: check_call(shell=True) and the always-shell helpers ---
def run_more(request):
    subprocess.check_call("ping -c1 " + request.args.get("host", ""), shell=True)  # CMD002
    subprocess.getoutput("ls " + request.args.get("dir", ""))  # CMD002
    subprocess.getstatusoutput(request.args.get("cmd", ""))  # CMD002


# --- Issue #1078: TMO001 gunicorn worker timeout disabled ---
def serve():
    subprocess.run(["gunicorn", "--timeout", "0", "app:app"])  # TMO001

# --- Issue #390: an allowlist guard without an exiting else is no guard ---
def run_unguarded(user):
    if user in ("ls", "pwd"):
        os.system(user)  # CMD002 (value can still be anything else)
# BIND001: service bound to all interfaces (issue #583)
app.run(host="0.0.0.0", port=5000)  # BIND001

# --- Issue #1140: GQL002 GraphQLView graphiql=True ---
app.add_url_rule('/graphql', view_func=GraphQLView.as_view('graphql', schema=schema, graphiql=True))  # GQL002
urlpatterns = [path('graphql/', GraphQLView.as_view(graphiql=True))]  # GQL002
graphql_view = GraphQLView.as_view(
    'graphql',
    schema=schema,
    graphiql=True,
)  # GQL002 (multiline registration)

# --- Issue #1183: HOST001 Django ALLOWED_HOSTS wildcard ---
ALLOWED_HOSTS = ['*']  # HOST001
