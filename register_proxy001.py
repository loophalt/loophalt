#!/usr/bin/env python3
with open('loophalt.py', 'r') as f:
    content = f.read()

old = '    ("PROXY002", ("py",), rule_PROXY002),'
new = '    ("PROXY001", ("js",), rule_PROXY001),\n    ("PROXY002", ("py",), rule_PROXY002),'

if old in content:
    content = content.replace(old, new)
    with open('loophalt.py', 'w') as f:
        f.write(content)
    print("SUCCESS: Registered PROXY001")
else:
    print("ERROR: Could not find PROXY002 registration")
