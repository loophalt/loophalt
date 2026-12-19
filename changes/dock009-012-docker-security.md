## Add DOCK009-012 Docker Security Rules

### New Rules
- **DOCK009**: Detects chmod with setuid/setgid bits in RUN commands
- **DOCK010**: Detects dangerous EXPOSE ports (2375, 22, 3389)
- **DOCK011**: Detects insecure HTTP git/pip URLs
- **DOCK012**: Detects debug mode and development ENV variables

### Impact
- Improves container security detection
- Catches common Docker misconfigurations
- Prevents information disclosure and privilege escalation

### Test Coverage
- Added vulnerable Dockerfile (triggers all 4 rules)
- Added clean Dockerfile (passes all checks)
- Updated selftest.py coverage
