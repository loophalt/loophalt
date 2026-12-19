## Add PROXY001 Express Proxy Trust Rule

### New Rule
- **PROXY001**: Detects app.set('trust proxy', true)

### Impact
- Catches unsafe Express proxy configuration
- Prevents IP spoofing via X-Forwarded-For headers
- Improves web application security

### Test Coverage
- Added vulnerable JavaScript fixture
- Added safe proxy configuration example
- Updated selftest coverage
