#!/usr/bin/env python3
with open('loophalt.py', 'r') as f:
    content = f.read()

old = '    ("TMO001", ("go", "js", "py", "rs", "cs", "rb"), rule_TMO001),'
new = '    ("TMO001", ("go", "js", "py", "php", "rs", "cs", "rb"), rule_TMO001),'

if old in content:
    content = content.replace(old, new)
    with open('loophalt.py', 'w') as f:
        f.write(content)
    print("SUCCESS: Updated TMO001 registry to include php")
else:
    print("ERROR: Could not find TMO001 registration")
