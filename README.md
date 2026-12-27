<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg">
    <img alt="SPERIXLABS LTD" src="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg" height="36">
  </picture>
</p>

# posture-audit

Zero-dependency Python CLI by **[SPERIXLABS LTD](https://sperixlabs.org)** for **100% passive** external security posture auditing of domains—covering TLS transport, HTTP security headers, email authentication (`SPF`, `DKIM`, `DMARC`, `MTA-STS`, `TLSRPT`), `CAA`, `DNSSEC`, RFC 9116 `security.txt`, and OpenPGP `WKD`.

Built for security engineers, CISOs, and CI/CD pipelines that need fast, deterministic perimeter verification without running intrusive scanners.

## Checks Included

| Control ID | Surface | What Is Verified |
|---|---|---|
| `TLS-TRANSPORT` | HTTPS / TLS | Valid certificate chain, days remaining (`>= 14d`), negotiated TLS version, and TLS 1.1 rejection |
| `WEB-HEADERS` | HTTP Response Headers | `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options: nosniff`, `Referrer-Policy` |
| `EMAIL-SPF` | DNS `TXT` | Single valid `v=spf1` record (flags RFC 7208 multi-SPF permerrors and `+all`) |
| `EMAIL-DMARC` | DNS `_dmarc` | `v=DMARC1` presence and enforcement policy (`p=reject` vs `quarantine`/`none`) |
| `EMAIL-DKIM` | DNS `._domainkey` | Active DKIM selector detection (built-in common selectors + custom `--dkim-selector`) |
| `DNS-CAA` | DNS `CAA` | Certificate Authority Authorization records restricting issuance |
| `EMAIL-MTASTS` | DNS + HTTPS | `_mta-sts` TXT + live `https://mta-sts.<domain>/.well-known/mta-sts.txt` (`mode: enforce`) |
| `EMAIL-TLSRPT` | DNS `_smtp._tls` | RFC 8460 SMTP TLS failure reporting (`v=TLSRPTv1`) |
| `DNS-DNSSEC` | DNS `DNSKEY` | Zone signing verification |
| `TRUST-SECTXT` | HTTPS `.well-known` | RFC 9116 `/.well-known/security.txt` validation |
| `TRUST-WKD` | HTTPS OpenPGP WKD | Optional `--wkd-email` verification against RFC z-base-32 SHA-1 WKD path |

## Installation

Requires Python 3.10+ (zero third-party Python packages; uses system `dig` and `openssl` when available).

```bash
pip install git+https://github.com/SPERIXLABS/posture-audit.git
```

Or run directly from a clone:

```bash
git clone https://github.com/SPERIXLABS/posture-audit.git
cd posture-audit
PYTHONPATH=src python3 -m posture_audit.cli sperixlabs.org --wkd-email security@sperixlabs.org
```

## Usage Examples

```bash
# Terminal table
posture-audit sperixlabs.org --wkd-email security@sperixlabs.org

# JSON output for pipelines / SIEM
posture-audit sperixlabs.org --format json

# Markdown report for PR comments / audit tickets
posture-audit sperixlabs.org --format markdown

# CI gate: exit code 2 if any GAP is detected
posture-audit sperixlabs.org --fail-on gap
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 SPERIXLABS LTD.
