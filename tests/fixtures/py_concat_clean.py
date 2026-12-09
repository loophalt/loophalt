import os, sys, shlex, subprocess, requests
user = sys.argv[1]
safe = shlex.quote(user)
os.system("ls " + safe)
os.system("ls " + safe + " -l")
subprocess.run("ls " + safe, shell=True)
os.system("ls -l")
os.system("ls " + "-l")
open("/tmp/fixed.txt").read()
open("/tmp/" + "fixed.txt").read()
requests.get("https://example.com/x", timeout=10)
requests.get("https://example.com/" + "x", timeout=10)
