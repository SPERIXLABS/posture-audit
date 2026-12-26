"""Passive external security posture auditor CLI (zero external Python dependencies)."""
from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Callable

from . import __version__

DEFAULT_DKIM_SELECTORS = (
    "sig1",
    "google",
    "selector1",
    "selector2",
    "default",
    "k1",
    "mail",
    "s1",
    "s2",
)


@dataclasses.dataclass
class CheckResult:
    id: str
    area: str
    status: str  # PASS | WARN | GAP
    evidence: str
    recommendation: str = ""


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    for prefix in ("https://", "http://"):
        if d.startswith(prefix):
            d = d[len(prefix) :]
    return d.split("/")[0].split(":")[0].rstrip(".")


def zbase32_encode(data: bytes) -> str:
    alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
    bits = "".join(f"{b:08b}" for b in data)
    out = []
    for i in range(0, len(bits), 5):
        chunk = bits[i : i + 5].ljust(5, "0")
        out.append(alphabet[int(chunk, 2)])
    return "".join(out)


def wkd_hash(local_part: str) -> str:
    return zbase32_encode(hashlib.sha1(local_part.lower().encode("utf-8")).digest())


def run_dig(qtype: str, name: str, timeout: int = 4) -> list[str]:
    if not shutil.which("dig"):
        return []
    try:
        out = subprocess.check_output(
            ["dig", "+short", f"+time={timeout}", "+tries=2", qtype, name],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout * 2 + 2,
        )
        return [ln.strip() for ln in out.splitlines() if ln.strip()]
    except Exception:
        return []


def fetch_url(url: str, method: str = "HEAD", timeout: int = 8) -> tuple[int | None, dict[str, str], str]:
    req = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": f"SPERIXLABS-posture-audit/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(8192).decode("utf-8", errors="replace") if method == "GET" else ""
            return resp.status, hdrs, body
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, hdrs, ""
    except Exception:
        return None, {}, ""


def probe_tls(domain: str, port: int = 443, timeout: int = 8) -> dict:
    info = {
        "ok": False,
        "protocol": None,
        "days_left": None,
        "issuer": None,
        "tls11_rejected": None,
        "error": None,
    }
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                info["ok"] = True
                info["protocol"] = ssock.version()
                cert = ssock.getpeercert()
                exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc
                )
                info["days_left"] = (exp - datetime.datetime.now(datetime.timezone.utc)).days
                issuer = dict(x[0] for x in cert.get("issuer", []))
                info["issuer"] = issuer.get("organizationName") or issuer.get("commonName") or "Unknown"
    except Exception as exc:
        info["error"] = str(exc)

    if info["ok"] and shutil.which("openssl"):
        try:
            proc = subprocess.run(
                ["openssl", "s_client", "-connect", f"{domain}:{port}", "-servername", domain, "-tls1_1"],
                input=b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=6,
            )
            txt = proc.stdout.decode("utf-8", errors="replace")
            info["tls11_rejected"] = ("Protocol  : TLSv1.1" not in txt and "Protocol: TLSv1.1" not in txt)
        except Exception:
            info["tls11_rejected"] = None
    return info


def evaluate_spf(txts: list[str]) -> CheckResult:
    spfs = [t.strip('"').replace('" "', "") for t in txts if t.strip('"').lower().startswith("v=spf1")]
    if len(spfs) == 0:
        return CheckResult("EMAIL-SPF", "Email Auth: SPF", "GAP", "No SPF TXT record published", "Publish a single v=spf1 record ending in ~all or -all.")
    if len(spfs) > 1:
        return CheckResult("EMAIL-SPF", "Email Auth: SPF", "GAP", f"{len(spfs)} SPF records found (RFC 7208 permerror)", "Merge into a single v=spf1 TXT record.")
    rec = spfs[0]
    if "+all" in rec:
        return CheckResult("EMAIL-SPF", "Email Auth: SPF", "GAP", f"Permissive +all policy: {rec}", "Replace +all with ~all or -all.")
    if "-all" in rec or "~all" in rec:
        return CheckResult("EMAIL-SPF", "Email Auth: SPF", "PASS", rec)
    return CheckResult("EMAIL-SPF", "Email Auth: SPF", "WARN", rec, "End SPF policy with ~all or -all.")


def evaluate_dmarc(txts: list[str]) -> CheckResult:
    recs = [t.strip('"').replace('" "', "") for t in txts if "v=dmarc1" in t.lower()]
    if not recs:
        return CheckResult("EMAIL-DMARC", "Email Auth: DMARC", "GAP", "No _dmarc TXT record published", "Publish v=DMARC1; p=quarantine or p=reject with rua= reporting.")
    rec = recs[0]
    low = rec.lower()
    m = re.search(r"(?:^|[;\s])p\s*=\s*(reject|quarantine|none)\b", low)
    policy = m.group(1) if m else "none"
    if policy == "reject":
        return CheckResult("EMAIL-DMARC", "Email Auth: DMARC", "PASS", rec)
    if policy == "quarantine":
        return CheckResult("EMAIL-DMARC", "Email Auth: DMARC", "WARN", rec, "Promote p=quarantine to p=reject after verifying alignment.")
    return CheckResult("EMAIL-DMARC", "Email Auth: DMARC", "WARN", rec, "p=none only monitors; enforce p=quarantine or p=reject.")


def evaluate_headers(code: int | None, hdrs: dict[str, str]) -> CheckResult:
    if code is None:
        return CheckResult("WEB-HEADERS", "HTTP Security Headers", "GAP", "HTTPS endpoint unreachable", "Verify HTTPS ingress on port 443.")
    hsts = hdrs.get("strict-transport-security", "")
    csp = hdrs.get("content-security-policy", "")
    xfo = hdrs.get("x-frame-options", "")
    xcto = hdrs.get("x-content-type-options", "")
    ref = hdrs.get("referrer-policy", "")
    missing = []
    hsts_m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
    if not hsts or not hsts_m or int(hsts_m.group(1)) <= 0:
        missing.append("HSTS")
    if not csp:
        missing.append("CSP")
    if not xfo and "frame-ancestors" not in csp.lower():
        missing.append("X-Frame-Options/frame-ancestors")
    if xcto.lower() != "nosniff":
        missing.append("X-Content-Type-Options")
    if not ref:
        missing.append("Referrer-Policy")
    if not missing:
        return CheckResult("WEB-HEADERS", "HTTP Security Headers", "PASS", f"HTTP {code}; HSTS, CSP, framing, nosniff & Referrer-Policy present")
    status = "WARN" if len(missing) <= 2 else "GAP"
    return CheckResult("WEB-HEADERS", "HTTP Security Headers", status, f"HTTP {code}; missing {', '.join(missing)}", f"Add missing response headers: {', '.join(missing)}.")


def audit_domain(
    domain: str,
    *,
    dkim_selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS,
    wkd_email: str | None = None,
    dig_fn: Callable[[str, str], list[str]] = run_dig,
    fetch_fn: Callable[[str, str], tuple[int | None, dict[str, str], str]] = fetch_url,
    tls_fn: Callable[[str], dict] = probe_tls,
) -> dict:
    domain = normalize_domain(domain)
    results: list[CheckResult] = []

    # 1. TLS Transport
    tls = tls_fn(domain)
    if not tls.get("ok"):
        results.append(CheckResult("TLS-TRANSPORT", "HTTPS & TLS Transport", "GAP", f"TLS failed ({tls.get('error') or 'unreachable'})", "Enable valid TLS 1.2/1.3 certificate on port 443."))
    else:
        days = tls.get("days_left") or 0
        proto = tls.get("protocol") or "Unknown"
        issuer = tls.get("issuer") or "Unknown"
        legacy_ok = tls.get("tls11_rejected")
        ev = f"{proto} ({days}d valid, {issuer})"
        if legacy_ok is True:
            ev += "; TLS 1.1 rejected"
        elif legacy_ok is False:
            ev += "; TLS 1.1 ACCEPTED"
        if days < 14 or legacy_ok is False:
            results.append(CheckResult("TLS-TRANSPORT", "HTTPS & TLS Transport", "GAP", ev, "Renew certificate (<14d) and disable TLS 1.0/1.1."))
        else:
            results.append(CheckResult("TLS-TRANSPORT", "HTTPS & TLS Transport", "PASS", ev))

    # 2. HTTP Security Headers
    code, hdrs, _ = fetch_fn(f"https://{domain}/", "HEAD")
    results.append(evaluate_headers(code, hdrs))

    # 3. SPF
    results.append(evaluate_spf(dig_fn("TXT", domain)))

    # 4. DMARC
    results.append(evaluate_dmarc(dig_fn("TXT", f"_dmarc.{domain}")))

    # 5. DKIM (common selectors)
    found_dkim = []
    for sel in dkim_selectors:
        name = f"{sel}._domainkey.{domain}"
        if dig_fn("TXT", name) or dig_fn("CNAME", name):
            found_dkim.append(sel)
            break
    if found_dkim:
        results.append(CheckResult("EMAIL-DKIM", "Email Auth: DKIM", "PASS", f"Active DKIM selector found ({found_dkim[0]}._domainkey.{domain})"))
    else:
        results.append(CheckResult("EMAIL-DKIM", "Email Auth: DKIM", "WARN", "No common DKIM selector detected (may use a custom selector)", "Verify DKIM signing selector with your mail provider."))

    # 6. CAA
    caas = dig_fn("CAA", domain)
    if caas:
        results.append(CheckResult("DNS-CAA", "Certificate Authority (CAA)", "PASS", "; ".join(caas)))
    else:
        results.append(CheckResult("DNS-CAA", "Certificate Authority (CAA)", "GAP", "No CAA record published", "Add CAA 0 issue / issuewild / iodef records restricting certificate issuance."))

    # 7. MTA-STS
    sts_txt = [t.strip('"') for t in dig_fn("TXT", f"_mta-sts.{domain}") if "v=stsv1" in t.lower()]
    if sts_txt:
        sc, _, body = fetch_fn(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", "GET")
        if sc == 200 and "mode: enforce" in body.lower():
            results.append(CheckResult("EMAIL-MTASTS", "SMTP Transport: MTA-STS", "PASS", f"{sts_txt[0]} (policy mode: enforce)"))
        elif sc == 200:
            results.append(CheckResult("EMAIL-MTASTS", "SMTP Transport: MTA-STS", "WARN", f"{sts_txt[0]} (policy fetched, not mode: enforce)", "Promote MTA-STS policy to mode: enforce once MX TLS is verified."))
        else:
            results.append(CheckResult("EMAIL-MTASTS", "SMTP Transport: MTA-STS", "WARN", f"_mta-sts DNS exists, policy URL returned HTTP {sc or 'err'}", "Serve valid /.well-known/mta-sts.txt over HTTPS."))
    else:
        results.append(CheckResult("EMAIL-MTASTS", "SMTP Transport: MTA-STS", "GAP", "No _mta-sts TXT record", "Publish _mta-sts TXT and https://mta-sts.<domain>/.well-known/mta-sts.txt."))

    # 8. TLSRPT
    tlsrpt = [t.strip('"') for t in dig_fn("TXT", f"_smtp._tls.{domain}") if "v=tlsrptv1" in t.lower()]
    if tlsrpt:
        results.append(CheckResult("EMAIL-TLSRPT", "SMTP Reporting: TLSRPT", "PASS", tlsrpt[0]))
    else:
        results.append(CheckResult("EMAIL-TLSRPT", "SMTP Reporting: TLSRPT", "WARN", "No _smtp._tls TXT record", "Publish v=TLSRPTv1; rua=mailto:security@<domain>."))

    # 9. DNSSEC
    dnskey = dig_fn("DNSKEY", domain)
    if dnskey:
        results.append(CheckResult("DNS-DNSSEC", "DNS Integrity: DNSSEC", "PASS", f"{len(dnskey)} DNSKEY record(s) published"))
    else:
        results.append(CheckResult("DNS-DNSSEC", "DNS Integrity: DNSSEC", "WARN", "Zone is unsigned (no DNSKEY)", "Enable DNSSEC at your authoritative DNS host and publish DS at registrar."))

    # 10. security.txt (+ optional OpenPGP WKD)
    sc, _, body = fetch_fn(f"https://{domain}/.well-known/security.txt", "GET")
    if sc == 200 and "contact:" in body.lower():
        exp_m = re.search(r"^Expires:\s*(.+)$", body, re.M | re.I)
        expired = False
        if exp_m:
            raw_exp = exp_m.group(1).strip()
            try:
                parsed_exp = datetime.datetime.fromisoformat(raw_exp.replace("Z", "+00:00"))
                if parsed_exp.tzinfo is None:
                    parsed_exp = parsed_exp.replace(tzinfo=datetime.timezone.utc)
                expired = parsed_exp <= datetime.datetime.now(datetime.timezone.utc)
            except ValueError:
                expired = True
        if expired:
            results.append(CheckResult("TRUST-SECTXT", "Disclosure (RFC 9116)", "WARN", "Published /.well-known/security.txt has expired or invalid Expires timestamp", "Renew the RFC 9116 Expires timestamp in /.well-known/security.txt."))
        else:
            results.append(CheckResult("TRUST-SECTXT", "Disclosure (RFC 9116)", "PASS", "Valid /.well-known/security.txt published"))
    else:
        results.append(CheckResult("TRUST-SECTXT", "Disclosure (RFC 9116)", "WARN", f"Missing or invalid /.well-known/security.txt (HTTP {sc or 'err'})", "Publish RFC 9116 security.txt with Contact and Expires fields."))

    if wkd_email and "@" in wkd_email:
        local, wkd_dom = wkd_email.split("@", 1)
        h = wkd_hash(local)
        wkd_url = f"https://{wkd_dom}/.well-known/openpgpkey/hu/{h}"
        wcode, _, _ = fetch_fn(wkd_url, "HEAD")
        if wcode == 200:
            results.append(CheckResult("TRUST-WKD", "OpenPGP WKD", "PASS", f"Key published for {wkd_email} ({h})"))
        else:
            results.append(CheckResult("TRUST-WKD", "OpenPGP WKD", "WARN", f"No WKD key at {wkd_url} (HTTP {wcode or 'err'})", "Publish binary OpenPGP key via WKD for out-of-band verification."))

    summary = {
        "pass": sum(1 for r in results if r.status == "PASS"),
        "warn": sum(1 for r in results if r.status == "WARN"),
        "gap": sum(1 for r in results if r.status == "GAP"),
        "total": len(results),
    }
    return {
        "domain": domain,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": f"sperix-posture-audit/{__version__}",
        "summary": summary,
        "checks": [dataclasses.asdict(r) for r in results],
    }


def render_table(report: dict) -> str:
    s = report["summary"]
    lines = [
        f"SPERIXLABS posture-audit — {report['domain']} ({report['timestamp_utc']})",
        f"Summary: {s['pass']} PASS | {s['warn']} WARN | {s['gap']} GAP (total {s['total']})",
        "-" * 88,
        f"{'STATUS':<8} {'CONTROL':<28} EVIDENCE",
        "-" * 88,
    ]
    for c in report["checks"]:
        lines.append(f"[{c['status']:<4}]  {c['area']:<28} {c['evidence']}")
    return "\n".join(lines)


def render_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        f"## External Security Posture Audit: `{report['domain']}`",
        "",
        f"**Timestamp (UTC):** `{report['timestamp_utc']}` · **Result:** `{s['pass']} PASS` · `{s['warn']} WARN` · `{s['gap']} GAP`",
        "",
        "| Status | Control | Passive Observation |",
        "|---|---|---|",
    ]
    for c in report["checks"]:
        ev = c["evidence"].replace("|", "\\|")
        lines.append(f"| **{c['status']}** | {c['area']} | `{ev}` |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="posture-audit",
        description="Zero-dependency passive external security posture auditor (SPERIXLABS LTD).",
    )
    ap.add_argument("domain", help="Target domain to audit passively (e.g., sperixlabs.org)")
    ap.add_argument("--format", choices=("table", "json", "markdown"), default="table", help="Output format")
    ap.add_argument("--dkim-selector", action="append", default=[], help="Additional DKIM selector(s) to check")
    ap.add_argument("--wkd-email", help="Optional email address to verify OpenPGP WKD publication")
    ap.add_argument(
        "--fail-on",
        choices=("none", "gap", "warn"),
        default="none",
        help="Exit non-zero (2) if any check meets or exceeds this severity (useful in CI)",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    selectors = tuple(args.dkim_selector) + DEFAULT_DKIM_SELECTORS
    report = audit_domain(args.domain, dkim_selectors=selectors, wkd_email=args.wkd_email)

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print(render_markdown(report))
    else:
        print(render_table(report))

    if args.fail_on == "gap" and report["summary"]["gap"] > 0:
        return 2
    if args.fail_on == "warn" and (report["summary"]["gap"] > 0 or report["summary"]["warn"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
