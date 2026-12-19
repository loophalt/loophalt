## Extend TMO001 to Detect PHP Timeout Bypass

### Changes
- Added PHP language support to existing TMO001 rule
- Detects set_time_limit(0) calls
- Detects ini_set('max_execution_time', 0)
- Prevents timeout bypass vulnerabilities

### Impact
- Improves PHP security analysis
- Catches denial of service vulnerabilities
- Extends existing rule to new language

### Test Coverage
- Added vulnerable PHP fixture
- Added safe timeout configuration
- Updated selftest coverage

### Breaking Changes
None - extends rule with new language support.
