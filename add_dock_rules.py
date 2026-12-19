#!/usr/bin/env python3
"""Add DOCK009, DOCK010, DOCK012 rules to loophalt.py"""

with open('loophalt.py', 'r') as f:
    lines = f.readlines()

# Find the insertion point after DOCK008
insert_pos = None
for i, line in enumerate(lines):
    if 'def rule_DOCK011' in line:
        insert_pos = i
        break

if not insert_pos:
    print("ERROR: Could not find insertion point")
    exit(1)

# New rules to insert
new_rules = '''
def rule_DOCK009(ctx):
    """Dockerfile RUN chmod with setuid/setgid bits in permission mode."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _docker_code_line(line)
        if _DOCK009_PAT.search(code):
            out.append(ctx.hit(
                "DOCK009", "high",
                "Dockerfile RUN chmod with setuid/setgid bits (04/02777)", i,
                "Setting setuid or setgid bits (04000 or 02000) in chmod "
                "commands can lead to privilege escalation if the executable "
                "is later compromised.",
                "Use restrictive permissions without setuid/setgid bits; "
                "prefer 755 or 644 depending on whether execution is needed."))
    return out


_DOCK009_PAT = re.compile(r"(?i)RUN\\s+.*chmod.*(?:[24])777")


def rule_DOCK010(ctx):
    """Dockerfile EXPOSE dangerous ports (2375, 22, 3389)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if _DOCK010_PAT.search(line):
            out.append(ctx.hit(
                "DOCK010", "high",
                "Dockerfile EXPOSE dangerous ports (2375, 22, 3389)", i,
                "Exposing dangerous ports like 2375 (Docker daemon), "
                "22 (SSH), or 3389 (RDP) can enable remote attacks against "
                "the container or host infrastructure.",
                "Only EXPOSE ports needed for the application; do not expose "
                "infrastructure management ports like 2375, 22, or 3389."))
    return out


_DOCK010_PAT = re.compile(r"(?i)EXPOSE\\s+(?:2375|22|3389)")


def rule_DOCK012(ctx):
    """Dockerfile ENV DEBUG or PRODUCTION=false variables."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if _DOCK012_PAT.search(line):
            out.append(ctx.hit(
                "DOCK012", "medium",
                "Dockerfile ENV DEBUG or PRODUCTION=false variables", i,
                "Debug mode or development environment flags in Dockerfile "
                "ENV variables may be baked into production images, exposing "
                "debugging endpoints and verbose error messages.",
                "Remove debug flags from Dockerfile; use --build-arg to pass "
                "environment settings at build time, or set them at runtime."))
    return out


_DOCK012_PAT = re.compile(r"(?i)ENV.*(?:DEBUG|DEV_MODE|PRODUCTION=false)")


'''

# Insert new rules before DOCK011
lines.insert(insert_pos, new_rules)

# Now find the registry to add the new rules
registry_start = None
for i, line in enumerate(lines):
    if 'RULES = [' in line:
        registry_start = i
        break

if registry_start:
    # Find the DOCK008 entry in registry and add new ones after it
    for i in range(registry_start, len(lines)):
        if '"DOCK008"' in lines[i]:
            # Find next good insertion point (after the DOCK008 line)
            j = i + 1
            while j < len(lines) and lines[j].strip().startswith(','):
                j += 1
            # Insert before the next rule (find it)
            for k in range(j, j + 10):
                if 'DOCK011' in lines[k] or '"DOCK' in lines[k]:
                    lines.insert(k, '    ("DOCK009", ("docker",), rule_DOCK009),\n')
                    lines.insert(k + 1, '    ("DOCK010", ("docker",), rule_DOCK010),\n')
                    lines.insert(k + 2, '    ("DOCK012", ("docker",), rule_DOCK012),\n')
                    break
            break

with open('loophalt.py', 'w') as f:
    f.writelines(lines)

print("SUCCESS: Added DOCK009, DOCK010, DOCK012 rules")
