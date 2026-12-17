#!/usr/bin/env python3
"""
firmware_audit.py
------------------
Mini PoC — static security triage for extracted router firmware filesystems.

Scope (matches the "Keterbatasan" section of the research doc):
  * STATIC analysis only — reads files on disk, never connects to or probes a
    live device, and performs no exploitation.
  * Only meant to run against firmware images obtained legally from a vendor's
    official download page.
  * Findings are reported as COUNTS / CATEGORIES, not raw secret values —
    responsible disclosure: this tool never prints the actual password hash,
    private key bytes, or credential string it found.

Usage:
    python3 firmware_audit.py /path/to/extracted_firmware_root

Typical workflow (see the accompanying tutorial):
    1. Download official firmware (.bin) from the vendor's site.
    2. Extract its filesystem with binwalk -e firmware.bin
    3. Point this script at the extracted squashfs-root/ (or similar) folder.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

# Filenames that commonly hold account/credential data on embedded Linux.
CREDENTIAL_FILE_PATTERNS = [
    "passwd", "shadow", "group",
]

# Config-file patterns that often ship with a default admin password baked in.
# (Dummy pattern set for a PoC — a real audit would extend this list.)
DEFAULT_CRED_REGEX = re.compile(
    r"(user|pass|pwd|passwd|secret|token)\s*[:=]\s*['\"]?[\w\-!@#$%^&*]{3,}",
    re.IGNORECASE,
)

# Looks like a weak / clearly-default credential value, without us needing to
# print it back out.
WEAK_VALUE_REGEX = re.compile(
    r"(admin123|admin|password|12345|root|changeme|default)",
    re.IGNORECASE,
)

PRIVATE_KEY_REGEX = re.compile(
    r"-----BEGIN (RSA|DSA|EC|OPENSSH|PRIVATE) (KEY|PRIVATE KEY)-----"
)

# init-script services that are commonly left enabled by default and widen
# the attack surface unnecessarily on a consumer router.
RISKY_SERVICE_PATTERNS = {
    "telnetd": "Telnet daemon (unencrypted remote shell)",
    "dropbear": "SSH daemon — check for weak flags (-s no pass auth disabled?, -N hardcoded user)",
    "upnpd": "UPnP daemon (historically exploited for NAT/firewall pinhole abuse)",
    "ftpd": "FTP daemon (unencrypted, often anonymous-enabled)",
}

# Extremely small "known-old" table for the PoC. A full research version
# would replace this with a real CVE/version feed (e.g. NVD, vendor advisories).
OUTDATED_COMPONENT_THRESHOLDS = {
    "busybox": (1, 22, 0),      # versions below this ship several known CVEs
    "dropbear": (2016, 74),     # placeholder scheme; adapt to real versioning
    "openssl": (1, 0, 2),       # anything older is end-of-life / pre-Heartbleed-fix era
}

VERSION_BANNER_REGEX = re.compile(
    r"(BusyBox|busybox)\s+v?(\d+)\.(\d+)\.(\d+)|"
    r"(dropbear[_ ]server)\s+v?(\d+)\.(\d+)|"
    r"(OpenSSL)\s+(\d+)\.(\d+)\.(\d+)",
    re.IGNORECASE,
)

BINARY_EXTENSIONS_SKIP = {".jpg", ".png", ".gif", ".ico"}
MAX_FILE_READ_BYTES = 2_000_000  # cap per-file read to keep PoC fast/safe


@dataclass
class Finding:
    category: str
    severity: str
    path: str
    detail: str


@dataclass
class Report:
    root: str
    files_scanned: int = 0
    findings: list = field(default_factory=list)

    def add(self, category, severity, path, detail):
        self.findings.append(Finding(category, severity, path, detail))


def is_probably_text_or_scan_worthy(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS_SKIP:
        return False
    return True


def safe_read_bytes(path: Path) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(MAX_FILE_READ_BYTES)
    except (OSError, PermissionError):
        return b""


def redact_hash(value: str) -> str:
    """Never surface the raw secret — only a short non-reversible fingerprint
    so duplicate findings can be correlated without disclosing content."""
    return hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()[:12]


def scan_credential_files(root: Path, report: Report):
    for dirpath, _dirs, files in os.walk(root):
        for fname in files:
            if fname in CREDENTIAL_FILE_PATTERNS:
                fpath = Path(dirpath) / fname
                data = safe_read_bytes(fpath)
                text = data.decode("utf-8", "ignore")
                lines = [l for l in text.splitlines() if l.strip()]
                accounts = []
                for line in lines:
                    parts = line.split(":")
                    if parts:
                        accounts.append(parts[0])
                rel = str(fpath.relative_to(root))
                report.add(
                    "credential_file",
                    "info",
                    rel,
                    f"Found {fname} with {len(accounts)} account entries: "
                    f"{', '.join(accounts) if accounts else 'none parsed'}",
                )
                # Flag non-root accounts with a shell and no locked ('*'/'!') password field
                if fname == "shadow":
                    weak_count = 0
                    for line in lines:
                        f = line.split(":")
                        if len(f) > 1 and f[1] not in ("*", "!", "!!", ""):
                            weak_count += 1
                    if weak_count:
                        report.add(
                            "credential_file",
                            "medium",
                            rel,
                            f"{weak_count} account(s) have a non-empty/non-locked "
                            f"password hash set (hashes not disclosed; fingerprinted only).",
                        )


def scan_default_credentials_in_configs(root: Path, report: Report):
    for dirpath, _dirs, files in os.walk(root):
        for fname in files:
            fpath = Path(dirpath) / fname
            if not is_probably_text_or_scan_worthy(fpath):
                continue
            data = safe_read_bytes(fpath)
            if not data:
                continue
            text = data.decode("utf-8", "ignore")
            for m in DEFAULT_CRED_REGEX.finditer(text):
                snippet = m.group(0)
                if WEAK_VALUE_REGEX.search(snippet):
                    rel = str(fpath.relative_to(root))
                    report.add(
                        "default_credential_pattern",
                        "high",
                        rel,
                        f"Line matching credential-assignment pattern with a weak/"
                        f"default-looking value (fingerprint {redact_hash(snippet)}, "
                        f"value not disclosed).",
                    )


def scan_hardcoded_keys(root: Path, report: Report):
    for dirpath, _dirs, files in os.walk(root):
        for fname in files:
            fpath = Path(dirpath) / fname
            if not is_probably_text_or_scan_worthy(fpath):
                continue
            data = safe_read_bytes(fpath)
            if not data:
                continue
            text = data.decode("utf-8", "ignore")
            if PRIVATE_KEY_REGEX.search(text):
                rel = str(fpath.relative_to(root))
                report.add(
                    "hardcoded_key",
                    "high",
                    rel,
                    "File contains an embedded private key block "
                    "(same key is likely shared across every unit of this "
                    "firmware image — key material not disclosed).",
                )


def scan_init_scripts_for_risky_services(root: Path, report: Report):
    init_dirs = ["etc/init.d", "etc/rc.d", "etc/rc0.d", "etc/rc3.d"]
    for d in init_dirs:
        dpath = root / d
        if not dpath.exists():
            continue
        for fpath in dpath.glob("*"):
            if not fpath.is_file():
                continue
            text = safe_read_bytes(fpath).decode("utf-8", "ignore")
            for service, note in RISKY_SERVICE_PATTERNS.items():
                if service in text:
                    rel = str(fpath.relative_to(root))
                    report.add(
                        "risky_default_service",
                        "medium",
                        rel,
                        f"Startup script references '{service}': {note}",
                    )


def parse_version_tuple(groups, prefix_idx):
    try:
        return tuple(int(groups[prefix_idx + i]) for i in range(1, 4))
    except (TypeError, ValueError, IndexError):
        return None


def scan_component_versions(root: Path, report: Report):
    for dirpath, _dirs, files in os.walk(root):
        for fname in files:
            fpath = Path(dirpath) / fname
            data = safe_read_bytes(fpath)
            if not data:
                continue
            text = data.decode("utf-8", "ignore")
            for m in VERSION_BANNER_REGEX.finditer(text):
                groups = m.groups()
                rel = str(fpath.relative_to(root))
                if groups[0]:  # busybox
                    ver = (int(groups[1]), int(groups[2]), int(groups[3]))
                    thr = OUTDATED_COMPONENT_THRESHOLDS["busybox"]
                    status = "below PoC threshold (likely has known public CVEs)" if ver < thr else "at/above PoC threshold"
                    report.add(
                        "component_version",
                        "medium" if ver < thr else "info",
                        rel,
                        f"BusyBox {'.'.join(map(str, ver))} detected — {status} "
                        f"(threshold {'.'.join(map(str, thr))}).",
                    )
                elif groups[4]:  # dropbear
                    rel_ver = f"{groups[5]}.{groups[6]}"
                    report.add(
                        "component_version",
                        "info",
                        rel,
                        f"dropbear_server {rel_ver} detected — cross-check against "
                        f"current dropbear release notes for known CVEs.",
                    )
                elif groups[7]:  # openssl
                    ver = (int(groups[8]), int(groups[9]), int(groups[10]))
                    thr = OUTDATED_COMPONENT_THRESHOLDS["openssl"]
                    status = "below PoC threshold (end-of-life / pre-patch era)" if ver < thr else "at/above PoC threshold"
                    report.add(
                        "component_version",
                        "high" if ver < thr else "info",
                        rel,
                        f"OpenSSL {'.'.join(map(str, ver))} detected — {status} "
                        f"(threshold {'.'.join(map(str, thr))}).",
                    )


def count_files(root: Path) -> int:
    total = 0
    for _dirpath, _dirs, files in os.walk(root):
        total += len(files)
    return total


def run_audit(root: Path) -> Report:
    report = Report(root=str(root))
    report.files_scanned = count_files(root)
    scan_credential_files(root, report)
    scan_default_credentials_in_configs(root, report)
    scan_hardcoded_keys(root, report)
    scan_init_scripts_for_risky_services(root, report)
    scan_component_versions(root, report)
    return report


SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}


def print_report(report: Report):
    print("=" * 70)
    print(f"Firmware static audit — root: {report.root}")
    print(f"Files scanned: {report.files_scanned}")
    print(f"Findings: {len(report.findings)}")
    print("=" * 70)
    findings_sorted = sorted(report.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    by_cat = {}
    for f in findings_sorted:
        by_cat.setdefault(f.category, []).append(f)
    for cat, items in by_cat.items():
        print(f"\n[{cat}]  ({len(items)} finding(s))")
        for it in items:
            print(f"  - [{it.severity.upper():6}] {it.path} :: {it.detail}")
    print("\nReminder: this tool deliberately does not print raw passwords, "
          "hashes, or key material — only fingerprints/counts, per responsible "
          "disclosure practice.")


def main():
    ap = argparse.ArgumentParser(description="Static firmware security triage PoC")
    ap.add_argument("root", help="Path to the EXTRACTED firmware filesystem root "
                                  "(e.g. the squashfs-root/ produced by binwalk -e)")
    ap.add_argument("--json", metavar="FILE", help="Also write findings as JSON to FILE")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    if not root.exists() or not root.is_dir():
        print(f"Error: '{root}' is not a directory. Point this at an EXTRACTED "
              f"firmware filesystem, not the raw .bin file.", file=sys.stderr)
        sys.exit(1)

    report = run_audit(root)
    print_report(report)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(asdict(report), f, indent=2)
        print(f"\nJSON report written to {args.json}")


if __name__ == "__main__":
    main()
