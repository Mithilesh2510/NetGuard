# Labelled corpus

`corpus/<split>/<vendor>/<name>.cfg` + `<name>.labels.yaml`

```yaml
vendor: fortios
FAIL: [NG-FW-001, NG-MGMT-001]     # true violations
UNKNOWN: [NG-LOG-002]              # genuinely undecidable from this export
# every other applicable rule is expected to PASS
```

* **dev**: use while building parsers and rules; CI requires an exact match.
* **heldout**: never tune against it; it is only for reporting results.

## Honest limitations of the current corpus
* All configs are **synthetic** (documentation IP ranges), written by the same author as the rules and
  labelled by hand from rule definitions and vendor defaults, not from the engine's output.
  Results on it show the engine is *internally consistent*, **not** that it is accurate on real networks.
* Before quoting accuracy numbers anywhere: add real, sanitised configs from varied OS versions, have a
  **second person** label the held-out set independently, and grow it to 15-20+ per vendor.
* FortiOS defaults used for `on_missing` (telnet off, SSH v1 off, lockout 3, timeout 5, strong-crypto on,
  banners off, syslog off, password policy off) are from FortiOS documentation as understood by the author;
  verify against the firmware you audit. JunOS `on_missing` assumptions (telnet/xnm-clear-text/ftp off,
  SSH v2, web-management off, SNMP default read-only, SRX default policy deny) are likewise from documentation as understood by
  the author; `root-login` default is deliberately left UNKNOWN.
* Never commit real device configs. `.gitignore` excludes `configs_private/` and `*.private.cfg`.

Run: `python -m netguard.evaluate corpus` (add `--split heldout`, `--json`).
