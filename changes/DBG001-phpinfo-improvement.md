## DBG001 PHP phpinfo() Detection Improvement

### Type
Improvement

### Description
Improved DBG001 regex pattern to catch more phpinfo() variants including:
- Uppercase PHPINFO()
- Variables with arguments: phpinfo(INFO_GENERAL)
- Better handling of false positives (methods, strings, comments)

### Impact
- Better detection of information disclosure vulnerabilities
- Reduced false negatives for PHP security analysis
- Improved test coverage with fixtures

### Breaking Changes
None - improved detection without changing existing behavior.
