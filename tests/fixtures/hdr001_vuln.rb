# Fixture: HDR001 ported to Ruby (issue #356) — a Rails entrypoint
# (config.ru) with no security-header protection anywhere in the
# file. (The mechanisms that silence the rule are covered by
# ruby_clean.rb and the inline cases in test_issue356_hdr001_ruby.)
# This lives in its own file because ruby_vuln.rb now carries
# HDR002's weak-header lines (issue #854), and those header-name
# strings silence HDR001's file-wide heuristic by design.
require_relative "config/environment"
run Rails.application # HDR001

# One high-severity line so this EXPECTED fixture exits 1:
# test_vulnerable_fixtures requires a critical/high finding per fixture,
# and HDR001 is medium-only (same pattern as hdr002_vuln.php).
password = "hunter2-secret" # SEC002
