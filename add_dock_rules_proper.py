#!/usr/bin/env python3
import re

# Read the file
with open('loophalt.py', 'r') as f:
    content = f.read()

# Insert the pattern definitions before DOCK008 patterns
dock008_patterns = '_DOCK008_PATS = [re.compile(p) for p in ('
insert_pos = content.rfind(dock008_patterns)
if insert_pos > 0:
    # Find the end of _DOCK008_PATS definition
    end_pos = content.find('\n\n\ndef rule_DOCK008', insert_pos)
    if end_pos > 0:
        # Insert new pattern definitions before DOCK008
        patterns = '''
_DOCK009_PAT = re.compile(r"(?i)RUN\\s+.*chmod.*(?:[24])777")

_DOCK010_PAT = re.compile(r"(?i)EXPOSE\\s+(?:2375|22|3389)")

_DOCK012_PAT = re.compile(r"(?i)ENV.*(?:DEBUG|DEV_MODE|PRODUCTION=false)")

'''
        content = content[:insert_pos] + patterns + content[insert_pos:]

# Now insert the rule functions before DOCK011
dock011_func = 'def rule_DOCK011(ctx):'
insert_pos2 = content.find(dock011_func)
if insert_pos2 > 0:
    # Find the previous function end (rule_DOCK008)
    prev_return = content.rfind('return out', 0, insert_pos2)
    prev_blank = content.find('\n\n\ndef', prev_return)
    
    rules_code = '''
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

'''
    content = content[:insert_pos2] + rules_code + content[insert_pos2:]

# Write back
with open('loophalt.py', 'w') as f:
    f.write(content)

print("SUCCESS: Added DOCK009, DOCK010, DOCK012 rules and patterns")
