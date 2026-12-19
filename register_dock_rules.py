#!/usr/bin/env python3
with open('loophalt.py', 'r') as f:
    content = f.read()

# Find and replace the DOCK008/DOCK011 section
old = '    ("DOCK008", ("docker",), rule_DOCK008),\n    ("DOCK011", ("docker",), rule_DOCK011),'
new = '''    ("DOCK008", ("docker",), rule_DOCK008),
    ("DOCK009", ("docker",), rule_DOCK009),
    ("DOCK010", ("docker",), rule_DOCK010),
    ("DOCK012", ("docker",), rule_DOCK012),
    ("DOCK011", ("docker",), rule_DOCK011),'''

if old in content:
    content = content.replace(old, new)
    with open('loophalt.py', 'w') as f:
        f.write(content)
    print("SUCCESS: Registered DOCK009, DOCK010, DOCK012")
else:
    print("ERROR: Could not find registration section")
    # Try to find what's there
    if 'DOCK008' in content and 'DOCK011' in content:
        idx = content.find('("DOCK008"')
        idx2 = content.find('("DOCK011"', idx)
        print(f"Found near {idx} to {idx2}")
        print(content[idx:idx2+100])
