#!/usr/bin/env python3
"""Deterministic scrubber and leak checker for live Databricks capture fixtures.

Scrubs workspace IDs, Databricks PATs, bearer/JWT tokens, AWS keys, pre-signed URL
signatures, PEM keys, workspace hostnames, SCIM group IDs, public IP addresses,
and real principal emails while preserving synthetic @example.test / @example.com /
@dev.local addresses, RFC 5737 / RFC 3849 / RFC 1918 / loopback IPs, and
surrounding quotes or delimiters.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRUB_EXTENSIONS = {".json", ".jsonl", ".yaml", ".yml", ".txt", ".csv", ".md"}
SYNTHETIC_EMAIL_DOMAINS = {"example.test", "dev.local", "example.com"}

RE_DATABRICKS_PAT = re.compile(r"\bdapi[a-fA-F0-9]{16,}\b")
RE_BEARER = re.compile(
    r"(?i)\bBearer\s+(?:(?=[A-Za-z0-9._\-~+/=]*[0-9._\-+/=])[A-Za-z0-9._\-~+/]{8,}=*|[A-Za-z0-9._\-~+/]{16,}=*)"
)
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
RE_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
RE_PRESIGNED = re.compile(
    r"(?i)\b(X-Amz-Signature|X-Amz-Security-Token|X-Amz-Credential|X-Amz-SignedHeaders|sig|se)=([^&\s\"'<>]+)"
)
RE_PEM_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
RE_AZURE_HOST = re.compile(r"\badb-\d+(?:\.\d+)?\.azuredatabricks\.net\b", re.IGNORECASE)
RE_AWS_HOST = re.compile(r"\bdbc-[a-z0-9-]+\.cloud\.databricks\.com\b", re.IGNORECASE)
RE_GCP_HOST = re.compile(r"\b[a-z0-9-]+\.(?:\d+\.)?gcp\.databricks\.com\b", re.IGNORECASE)
RE_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+-])")
RE_SCIM_GROUP_REF = re.compile(r"\bGroups/(\d{6,})\b")
RE_IPV4 = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")
RE_IPV6_CANDIDATE = re.compile(r"(?<![A-Za-z0-9:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![A-Za-z0-9:])")

SENSITIVE_ID_KEYS = {
    "workspace_id",
    "workspaceid",
    "org_id",
    "orgid",
    "account_id",
    "accountid",
    "metastore_id",
    "metastoreid",
    "subscription_id",
    "tenant_id",
}
SENSITIVE_SECRET_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "authorization",
    "secret",
    "client_secret",
    "aws_secret_access_key",
    "aws_session_token",
}
SAFE_IPV4_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/32"),
]
SAFE_IPV6_NETS = [
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
]


def is_safe_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in SAFE_IPV4_NETS)
    return any(ip_obj in net for net in SAFE_IPV6_NETS)


class DeterministicScrubber:
    def __init__(self) -> None:
        self._email_map: dict[str, str] = {}

    def scrub_text(self, text: str) -> str:
        out = RE_PEM_KEY.sub("REDACTED_PRIVATE_KEY", text)
        out = RE_DATABRICKS_PAT.sub("REDACTED_DATABRICKS_TOKEN", out)
        out = RE_BEARER.sub("Bearer REDACTED_BEARER_TOKEN", out)
        out = RE_JWT.sub("REDACTED_JWT_TOKEN", out)
        out = RE_AWS_KEY.sub("REDACTED_AWS_KEY", out)
        out = RE_PRESIGNED.sub(r"\1=REDACTED_SIG", out)
        out = RE_AZURE_HOST.sub("adb-0000000000000000.0.azuredatabricks.net", out)
        out = RE_AWS_HOST.sub("dbc-00000000-0000.cloud.databricks.com", out)
        out = RE_GCP_HOST.sub("0000000000000000.0.gcp.databricks.com", out)
        out = RE_SCIM_GROUP_REF.sub("Groups/00000000000000", out)
        out = RE_EMAIL.sub(self._replace_email, out)
        out = RE_IPV4.sub(self._replace_ipv4, out)
        out = RE_IPV6_CANDIDATE.sub(self._replace_ipv6, out)
        return out

    def _replace_email(self, match: re.Match[str]) -> str:
        full = match.group(0)
        domain = match.group(2).lower()
        if domain in SYNTHETIC_EMAIL_DOMAINS:
            return full
        key = full.lower()
        if key not in self._email_map:
            idx = len(self._email_map) + 1
            self._email_map[key] = f"scrubbed-user-{idx}@example.test"
        return self._email_map[key]

    @staticmethod
    def _replace_ipv4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            return candidate
        if is_safe_ip(addr):
            return candidate
        return "198.51.100.254"

    @staticmethod
    def _replace_ipv6(match: re.Match[str]) -> str:
        candidate = match.group(1)
        if candidate.count(":") < 2:
            return candidate
        try:
            addr = ipaddress.IPv6Address(candidate)
        except ipaddress.AddressValueError:
            return candidate
        if is_safe_ip(addr):
            return candidate
        return "2001:db8::ffff"

    def scrub_json_value(self, value: Any, parent_key: str = "") -> Any:
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for k, v in value.items():
                k_lower = str(k).lower()
                if k_lower in SENSITIVE_ID_KEYS:
                    if isinstance(v, str):
                        cleaned[k] = "00000000-0000-0000-0000-000000000000" if "metastore" in k_lower else "0000000000000000"
                    else:
                        cleaned[k] = 0
                elif k_lower in SENSITIVE_SECRET_KEYS:
                    cleaned[k] = "REDACTED_SECRET"
                elif k_lower == "id" and isinstance(v, str) and v.isdigit() and len(v) >= 10:
                    cleaned[k] = "00000000000000"
                elif parent_key == "groups" and k_lower == "value" and isinstance(v, str) and v.isdigit() and len(v) >= 10:
                    cleaned[k] = "00000000000000"
                else:
                    cleaned[k] = self.scrub_json_value(v, parent_key=k_lower)
            return cleaned
        if isinstance(value, list):
            return [self.scrub_json_value(item, parent_key=parent_key) for item in value]
        if isinstance(value, str):
            return self.scrub_text(value)
        return value

    def scrub_file(self, src_path: Path, dst_path: Path) -> None:
        raw = src_path.read_text(encoding="utf-8")
        ext = src_path.suffix.lower()

        if ext == ".json":
            try:
                parsed = json.loads(raw)
                scrubbed = self.scrub_json_value(parsed)
                dst_path.write_text(json.dumps(scrubbed, indent=2) + "\n", encoding="utf-8")
                return
            except json.JSONDecodeError:
                pass
        elif ext == ".jsonl":
            out_lines = []
            for line in raw.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                    scrubbed = self.scrub_json_value(parsed)
                    out_lines.append(json.dumps(scrubbed))
                except json.JSONDecodeError:
                    out_lines.append(self.scrub_text(stripped))
            dst_path.write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")
            return

        dst_path.write_text(self.scrub_text(raw), encoding="utf-8")


def scrub_directory(src_dir: Path, dst_dir: Path) -> int:
    scrubber = DeterministicScrubber()
    count = 0
    for path in sorted(src_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in SCRUB_EXTENSIONS:
            continue
        rel = path.relative_to(src_dir)
        out_path = dst_dir / rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        scrubber.scrub_file(path, out_path)
        count += 1
    return count


def find_leaks_in_text(text: str) -> list[str]:
    findings: list[str] = []
    if RE_PEM_KEY.search(text):
        findings.append("pem_private_key")
    if RE_DATABRICKS_PAT.search(text):
        findings.append("databricks_pat")
    for m in RE_BEARER.finditer(text):
        if m.group(0) != "Bearer REDACTED_BEARER_TOKEN":
            findings.append("bearer_token")
            break
    if RE_JWT.search(text):
        findings.append("jwt_token")
    if RE_AWS_KEY.search(text):
        findings.append("aws_access_key")
    for m in RE_PRESIGNED.finditer(text):
        if m.group(2) != "REDACTED_SIG":
            findings.append("presigned_url_signature")
            break
    for m in RE_AWS_HOST.finditer(text):
        if m.group(0).lower() != "dbc-00000000-0000.cloud.databricks.com":
            findings.append("non_zeroed_aws_workspace_host")
            break
    for m in RE_AZURE_HOST.finditer(text):
        if m.group(0).lower() != "adb-0000000000000000.0.azuredatabricks.net":
            findings.append("non_zeroed_azure_workspace_host")
            break
    for m in RE_GCP_HOST.finditer(text):
        if m.group(0).lower() != "0000000000000000.0.gcp.databricks.com":
            findings.append("non_zeroed_gcp_workspace_host")
            break
    for m in RE_EMAIL.finditer(text):
        if m.group(2).lower() not in SYNTHETIC_EMAIL_DOMAINS:
            findings.append("non_synthetic_email")
            break
    for m in RE_IPV4.finditer(text):
        try:
            addr = ipaddress.IPv4Address(m.group(1))
        except ipaddress.AddressValueError:
            continue
        if not is_safe_ip(addr):
            findings.append("public_ipv4")
            break
    return findings


def check_leaks(paths: list[Path]) -> list[tuple[Path, int, str]]:
    leaks: list[tuple[Path, int, str]] = []
    files: list[Path] = []
    for p in paths:
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in SCRUB_EXTENSIONS:
                    files.append(child)

    for file_path in files:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        saw_pem = False
        for line_no, line in enumerate(text.splitlines(), start=1):
            for kind in find_leaks_in_text(line):
                if kind == "pem_private_key":
                    saw_pem = True
                leaks.append((file_path, line_no, kind))
        if not saw_pem and RE_PEM_KEY.search(text):
            leaks.append((file_path, 1, "pem_private_key"))
    return leaks


def run_self_test() -> None:
    cases = [
        # (description, input_text, must_contain, must_not_contain)
        (
            "quote-preserving single-quoted email",
            "ERROR: principal 'alice.smith@acme-corp.io' rejected",
            ["'scrubbed-user-1@example.test'"],
            ["alice.smith", "acme-corp.io"],
        ),
        (
            "double-quoted email and synthetic email preservation",
            'users=["bob@corp.org", "agent-bot@example.test", "dev@dev.local", "x@example.com"]',
            ['"scrubbed-user-2@example.test"', '"agent-bot@example.test"', '"dev@dev.local"', '"x@example.com"'],
            ["bob@corp.org"],
        ),
        (
            "RFC 5737/3849/1918 preserved, public IP scrubbed",
            "ips=198.51.100.42,203.0.113.130,192.0.2.10,10.0.0.5,2001:db8:bad::7,8.8.8.8,2606:4700:4700::1111",
            ["198.51.100.42", "203.0.113.130", "192.0.2.10", "10.0.0.5", "2001:db8:bad::7", "198.51.100.254", "2001:db8::ffff"],
            ["8.8.8.8", "2606:4700"],
        ),
        (
            "PAT, Bearer, JWT, AWS key, presigned URL, PEM, workspace hosts, SCIM ref",
            (
                f"{'dapi'}{'0123456789abcdef' * 2} "
                "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345678 "
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0NTYifQ.sig87654321 "
                "AKIAIOSFODNN7EXAMPLE "
                "https://s3.amazonaws.com/b/k?X-Amz-Signature=deadbeef1234&sig=abc999 "
                "https://dbc-a1b2c3d4-e5f6.cloud.databricks.com "
                "adb-444555666777.8.azuredatabricks.net "
                "Groups/83624640607242"
            ),
            [
                "REDACTED_DATABRICKS_TOKEN",
                "Bearer REDACTED_BEARER_TOKEN",
                "REDACTED_JWT_TOKEN",
                "REDACTED_AWS_KEY",
                "X-Amz-Signature=REDACTED_SIG",
                "sig=REDACTED_SIG",
                "dbc-00000000-0000.cloud.databricks.com",
                "adb-0000000000000000.0.azuredatabricks.net",
                "Groups/00000000000000",
            ],
            [
                "dapi0123",
                "eyJhbGci",
                "AKIAIOSFODNN7EXAMPLE",
                "deadbeef1234",
                "abc999",
                "a1b2c3d4",
                "444555666777",
                "83624640607242",
            ],
        ),
    ]

    scrubber = DeterministicScrubber()
    for desc, inp, must_have, must_not in cases:
        out = scrubber.scrub_text(inp)
        for token in must_have:
            assert token in out, f"[{desc}] expected {token!r} in {out!r}"
        for token in must_not:
            assert token not in out, f"[{desc}] forbidden {token!r} leaked in {out!r}"
        assert not find_leaks_in_text(out), f"[{desc}] leak checker flagged scrubbed output: {out!r}"

    # Verify JSON key scrubbing & leak-checker roundtrip on temp directory
    with tempfile.TemporaryDirectory() as tmp:
        raw_dir = Path(tmp) / "raw"
        clean_dir = Path(tmp) / "clean"
        raw_dir.mkdir()
        raw_file = raw_dir / "capture.json"
        raw_file.write_text(
            json.dumps(
                {
                    "workspace_id": "1234567890123456",
                    "metastore_id": "11111111-2222-3333-4444-555555555555",
                    "id": "72869098390299",
                    "groups": [{"$ref": "Groups/83624640607242", "value": "83624640607242"}],
                    "aws_secret_access_key": "secret-val",
                    "userName": "alice.smith@acme-corp.io",
                }
            ),
            encoding="utf-8",
        )
        assert len(check_leaks([raw_dir])) >= 1, "expected leak checker to catch un-scrubbed raw file"
        scrub_directory(raw_dir, clean_dir)
        assert check_leaks([clean_dir]) == [], f"unexpected leaks after scrubbing: {check_leaks([clean_dir])}"

    print("scrub_conformance.py self-test: PASS (all table-driven + leak-check tests)")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scrub sensitive Databricks capture data and check conformance fixtures for leaks."
    )
    parser.add_argument("src_dir", nargs="?", type=Path, help="Raw capture directory (e.g. fixtures/live_raw)")
    parser.add_argument("dst_dir", nargs="?", type=Path, help="Output scrubbed fixture directory")
    parser.add_argument("--self-test", action="store_true", help="Run scrubber self-tests and exit")
    parser.add_argument(
        "--check-leaks",
        nargs="+",
        type=Path,
        metavar="PATH",
        help="Scan file(s) or directory(ies) for un-scrubbed secrets/PII and exit non-zero on findings",
    )
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return 0

    if args.check_leaks:
        leaks = check_leaks(args.check_leaks)
        if leaks:
            for path, line_no, kind in leaks:
                print(f"LEAK DETECTED [{kind}] {path}:{line_no}", file=sys.stderr)
            return 1
        print(f"leak check PASS across {len(args.check_leaks)} path(s)")
        return 0

    if not args.src_dir or not args.dst_dir:
        parser.error("src_dir and dst_dir are required unless --self-test or --check-leaks is passed")

    if not args.src_dir.is_dir():
        print(f"error: source directory does not exist: {args.src_dir}", file=sys.stderr)
        return 1

    count = scrub_directory(args.src_dir, args.dst_dir)
    print(f"scrubbed {count} file(s) from {args.src_dir} -> {args.dst_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
