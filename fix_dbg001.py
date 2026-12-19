#!/usr/bin/env python3
import re

with open('loophalt.py', 'r') as f:
    content = f.read()

# Replace the DBG001 PHP pattern
old_pattern = r're.compile(r"(?i)(?<![\w$>:-])\\?phpinfo\s*\(")'
new_pattern = r're.compile(r"(?i)(?<![\w$>:-])(?:\\)?phpinfo\s*\(|PHPINFO\s*\(")'

if old_pattern in content:
    content = content.replace(old_pattern, new_pattern)
    with open('loophalt.py', 'w') as f:
        f.write(content)
    print("SUCCESS: Pattern replaced")
else:
    print("Pattern not found, trying alternative")
    # Try without double escaping
    old_pattern2 = r're.compile(r"(?i)(?<![\w$>:-])\?phpinfo\s*\(")'
    if old_pattern2 in content:
        content = content.replace(old_pattern2, new_pattern)
        with open('loophalt.py', 'w') as f:
            f.write(content)
        print("SUCCESS: Pattern replaced (v2)")
    else:
        print("Pattern still not found, searching...")
        matches = re.findall(r're\.compile\(r".*phpinfo.*?\)', content)
        for i, m in enumerate(matches[:3]):
            print(f"Match {i}: {repr(m)}")
