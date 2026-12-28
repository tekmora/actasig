#!/usr/bin/env python3
"""Vendor verification and refresh checks for canonical JSON test vectors."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

MAX_BOUNDED_STEPS = 1024
NETWORK_TIMEOUT_SECONDS = 30
DEFAULT_PIN_PATH = Path("testdata/canonical-json/PIN.json")


def compute_sha256(data: bytes) -> str:
    """Return SHA-256 lowercase hex digest for the given bytes."""
    return hashlib.sha256(data).hexdigest()


def read_json_document(path: Path) -> dict[str, Any]:
    """Read and parse a JSON document from a file path."""
    try:
        content = path.read_text(encoding="utf-8")
        parsed = json.loads(content)
    except (OSError, json.JSONDecodeError) as err:
        raise ValueError(f"failed to read JSON from {path}: {err}") from err
    if not isinstance(parsed, dict):
        raise ValueError(f"JSON root in {path} must be an object")
    return parsed


def validate_pin_data(doc: dict[str, Any]) -> tuple[str, str, str, str]:
    """Validate required pin fields and return (repo, path, commit, sha256)."""
    required_keys = ("repository", "path", "commit", "sha256")
    for key in required_keys[:MAX_BOUNDED_STEPS]:
        val = doc.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"PIN document missing non-empty string field: {key}")
    return doc["repository"], doc["path"], doc["commit"], doc["sha256"]


def resolve_vector_path(repo_root: Path, pin_path: str) -> Path:
    """Resolve vector file path from repository root and pin path."""
    if pin_path.endswith(".json"):
        return repo_root / pin_path
    return repo_root / pin_path / "v1" / "vectors.json"


def resolve_remote_vector_path(pin_path: str) -> str:
    """Resolve remote relative path for vectors.json."""
    if pin_path.endswith(".json"):
        return pin_path
    return f"{pin_path.rstrip('/')}/v1/vectors.json"


def check_local_copy(
    pin_path: Path = DEFAULT_PIN_PATH, repo_root: Path | None = None
) -> int:
    """Compare SHA-256 of local vectors.json against PIN.json."""
    root = repo_root or Path.cwd()
    resolved_pin = root / pin_path if not pin_path.is_absolute() else pin_path
    try:
        pin_doc = read_json_document(resolved_pin)
        _, pin_rel, _, expected_sha = validate_pin_data(pin_doc)
        vector_file = resolve_vector_path(root, pin_rel)
        if not vector_file.is_file():
            sys.stderr.write(f"ERROR: vector file does not exist: {vector_file}\n")
            return 1
        data = vector_file.read_bytes()
        actual_sha = compute_sha256(data)
    except (ValueError, OSError) as err:
        sys.stderr.write(f"ERROR: pin validation failed: {err}\n")
        return 1

    if actual_sha != expected_sha:
        sys.stderr.write(
            f"MISMATCH: local vectors SHA-256 ({actual_sha}) != PIN ({expected_sha})\n"
        )
        return 1
    sys.stdout.write(f"OK: local canonical JSON vectors match PIN ({actual_sha})\n")
    return 0


def gh_api_read_vectors(
    repo: str, remote_rel_path: str, timeout: int = NETWORK_TIMEOUT_SECONDS
) -> bytes:
    """Read file content from GitHub repository contents API via gh cli."""
    endpoint = f"repos/{repo}/contents/{remote_rel_path}?ref=main"
    cmd = ["gh", "api", endpoint]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as err:
        raise RuntimeError(f"failed to execute gh api command: {err}") from err

    if proc.returncode != 0:
        err_msg = proc.stderr.strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"gh api {endpoint} failed: {err_msg}")

    try:
        response_doc = json.loads(proc.stdout)
    except json.JSONDecodeError as err:
        raise RuntimeError(f"gh api returned non-JSON output: {err}") from err

    if not isinstance(response_doc, dict) or "content" not in response_doc:
        raise RuntimeError("gh api response missing 'content' field")

    try:
        raw_b64 = response_doc["content"]
        return base64.b64decode(raw_b64)
    except (ValueError, TypeError) as err:
        raise RuntimeError(f"failed to decode base64 file content: {err}") from err


def refresh_check(
    pin_path: Path = DEFAULT_PIN_PATH,
    repo_root: Path | None = None,
    reader: Callable[[str, str], bytes] | None = None,
) -> int:
    """Read remote vectors via reader/gh api and compare against PIN.json."""
    root = repo_root or Path.cwd()
    resolved_pin = root / pin_path if not pin_path.is_absolute() else pin_path
    try:
        pin_doc = read_json_document(resolved_pin)
        repo, pin_rel, _, expected_sha = validate_pin_data(pin_doc)
        remote_path = resolve_remote_vector_path(pin_rel)
        fetcher = reader or (
            lambda r, p: gh_api_read_vectors(r, p, NETWORK_TIMEOUT_SECONDS)
        )
        data = fetcher(repo, remote_path)
        actual_sha = compute_sha256(data)
    except Exception as err:
        sys.stderr.write(f"ERROR: refresh check failed: {err}\n")
        return 1

    if actual_sha != expected_sha:
        sys.stderr.write(
            f"REFRESH MISMATCH: remote {repo}:{remote_path} SHA-256 "
            f"({actual_sha}) != PIN ({expected_sha})\n"
        )
        return 1
    sys.stdout.write(f"OK: remote {repo}:{remote_path} matches PIN ({actual_sha})\n")
    return 0


def _test_stub_reader_cases(tmp_dir: Path) -> bool:
    """Exercise refresh_check against stub readers for positive/negative/boundary cases."""
    valid_data = b'{"schema_version": "1.0.0"}\n'
    valid_sha = compute_sha256(valid_data)
    pin_file = tmp_dir / "PIN.json"
    pin_content = {
        "repository": "tekmora/actasig",
        "path": "testdata/canonical-json",
        "commit": "90feac45a49ca220cdbfcd1d22bcf9cafad64668",
        "sha256": valid_sha,
    }
    pin_file.write_text(json.dumps(pin_content), encoding="utf-8")

    if refresh_check(pin_file, tmp_dir, reader=lambda r, p: valid_data) != 0:
        return False

    tampered_data = b'{"schema_version": "1.0.0", "tampered": true}\n'
    if refresh_check(pin_file, tmp_dir, reader=lambda r, p: tampered_data) == 0:
        return False

    if refresh_check(pin_file, tmp_dir, reader=lambda r, p: b"") == 0:
        return False

    def failing_reader(r: str, p: str) -> bytes:
        raise ConnectionError("network unreachable")

    if refresh_check(pin_file, tmp_dir, reader=failing_reader) == 0:
        return False

    bad_pin = tmp_dir / "BAD_PIN.json"
    bad_pin.write_text(
        json.dumps({"repository": "tekmora/actasig", "path": "p"}), encoding="utf-8"
    )
    if refresh_check(bad_pin, tmp_dir, reader=lambda r, p: valid_data) == 0:
        return False

    return True


def _test_local_copy_cases(tmp_dir: Path) -> bool:
    """Exercise check_local_copy against local vectors for positive/negative/boundary cases."""
    good_bytes = b'{"vectors": []}\n'
    good_sha = compute_sha256(good_bytes)
    vectors_dir = tmp_dir / "testdata" / "canonical-json" / "v1"
    vectors_dir.mkdir(parents=True, exist_ok=True)
    vectors_path = vectors_dir / "vectors.json"
    vectors_path.write_bytes(good_bytes)

    pin_path = tmp_dir / "testdata" / "canonical-json" / "PIN.json"
    pin_data = {
        "repository": "tekmora/actasig",
        "path": "testdata/canonical-json",
        "commit": "90feac45a49ca220cdbfcd1d22bcf9cafad64668",
        "sha256": good_sha,
    }
    pin_path.write_text(json.dumps(pin_data), encoding="utf-8")

    if check_local_copy(pin_path, tmp_dir) != 0:
        return False

    vectors_path.write_bytes(good_bytes + b"x")
    if check_local_copy(pin_path, tmp_dir) == 0:
        return False

    vectors_path.unlink()
    if check_local_copy(pin_path, tmp_dir) == 0:
        return False

    return True


def run_selftest() -> int:
    """Run all selftests with stub readers and local fixtures."""
    with tempfile.TemporaryDirectory() as tmp_str:
        tmp_dir = Path(tmp_str)
        if not _test_stub_reader_cases(tmp_dir):
            sys.stderr.write("FAIL: stub reader test cases failed\n")
            return 1
        if not _test_local_copy_cases(tmp_dir):
            sys.stderr.write("FAIL: local copy test cases failed\n")
            return 1

    sys.stdout.write("OK: canonical_vectors selftest passed\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI dispatcher for canonical vector tooling."""
    args = sys.argv[1:] if argv is None else argv
    if not args:
        sys.stderr.write("usage: canonical_vectors.py {check|refresh-check|selftest}\n")
        return 2
    cmd = args[0]
    if cmd == "check":
        return check_local_copy()
    if cmd == "refresh-check":
        return refresh_check()
    if cmd == "selftest":
        return run_selftest()
    sys.stderr.write(f"unknown command: {cmd}\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
