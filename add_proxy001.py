#!/usr/bin/env python3
with open('loophalt.py', 'r') as f:
    content = f.read()

# Find where to insert PROXY001 pattern and rule (before PROXY002)
insert_marker = '_PROXY002_HOST_RE = re.compile('
pos = content.find(insert_marker)

if pos < 0:
    print("ERROR: Could not find insertion point")
    exit(1)

# Insert the pattern before PROXY002
proxy001_pattern = '''_PROXY001_PAT = re.compile(r"app\\.set\\(['\"]trust\\s+proxy['\"]")

'''
content = content[:pos] + proxy001_pattern + content[pos:]

# Now insert the rule function before PROXY002
proxy002_func = 'def rule_PROXY002(ctx):'
pos2 = content.find(proxy002_func)
if pos2 < 0:
    print("ERROR: Could not find PROXY002 function")
    exit(1)

proxy001_rule = '''def rule_PROXY001(ctx):
    """Express app.set('trust proxy', true) vulnerability."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if _PROXY001_PAT.search(line):
            out.append(ctx.hit(
                "PROXY001", "high",
                "Express app.set('trust proxy', true) vulnerability", i,
                "Setting 'trust proxy' to true makes Express trust the "
                "X-Forwarded-For header from any client, allowing "
                "attackers to spoof their IP address. This can bypass "
                "rate limiting, authentication checks, and IP-based "
                "access controls.",
                "Either disable 'trust proxy' or set it to a trusted IP "
                "address or subnet (e.g., '127.0.0.1' or an array of "
                "trusted proxy IPs) instead of true."))
    return out


'''

content = content[:pos2] + proxy001_rule + content[pos2:]

with open('loophalt.py', 'w') as f:
    f.write(content)

print("SUCCESS: Added PROXY001 rule")
