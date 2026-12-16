"""T1: reproducible environment and input manifest."""

import ctypes
import os
import platform
import subprocess
import sys
from pathlib import Path

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    ROOT,
    canonical_json_bytes,
    sha256_bytes,
    sha256_file,
    utc_now_iso,
    write_json,
)


def _git(*args):
    result = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    if result.returncode != 0:
        return None

    return result.stdout.rstrip("\r\n")


def _memory_bytes():
    try:
        if sys.platform == "win32":
            class MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = MemoryStatusEx()
            status.dwLength = ctypes.sizeof(
                MemoryStatusEx
            )

            if ctypes.windll.kernel32.GlobalMemoryStatusEx(
                ctypes.byref(status)
            ):
                return int(status.ullTotalPhys)

            return None

        if hasattr(os, "sysconf"):
            if "SC_PHYS_PAGES" in os.sysconf_names and (
                "SC_PAGE_SIZE" in os.sysconf_names
            ):
                return int(
                    os.sysconf("SC_PHYS_PAGES")
                    * os.sysconf("SC_PAGE_SIZE")
                )

    except Exception:
        return None

    return None


def _tool_version(module_name):
    try:
        from importlib import metadata
        return metadata.version(module_name)
    except Exception:
        pass

    try:
        module = __import__(module_name)
    except Exception:
        return None

    return getattr(module, "__version__", None)


def collect_input_hashes():
    patterns = [
        "modules/*.py",
        "formal/*.tla",
        "formal/*.cfg",
        "experiments/*.py",
        "scripts/run_security_assurance_mvp.py",
        "scripts/build_paper_tables.py",
        "policies/security-gates/*.json",
        "schemas/*.json",
        "tests/*.py",
        "tests/fixtures/sshd_config.insecure",
        "evaluation/results/*.json",
        "requirements-ci.txt",
        "version.txt",
    ]

    files = {}

    for pattern in patterns:
        for path in sorted(ROOT.glob(pattern)):
            if path.is_file():
                relative = path.relative_to(
                    ROOT
                ).as_posix()
                files[relative] = sha256_file(
                    path
                )

    digest = sha256_bytes(
        canonical_json_bytes(files)
    )

    return {
        "files": files,
        "file_count": len(files),
        "inputs_digest_sha256": digest,
    }


def collect_env_manifest(*, timestamp=None):
    commit = _git("rev-parse", "HEAD")
    short_commit = (
        commit[:12] if commit else None
    )
    status = _git(
        "status",
        "--porcelain",
        "--untracked-files=all",
    )
    dirty_paths = [
        line
        for line in (status or "").splitlines()
        if line.strip()
    ]

    memory_bytes = _memory_bytes()

    return {
        "schema_version": "1.0",
        "generated_at_utc": utc_now_iso(
            timestamp
        ),
        "repository": {
            "root": str(ROOT),
            "version_file": (
                (ROOT / "version.txt")
                .read_text(encoding="utf-8")
                .strip()
                if (ROOT / "version.txt").exists()
                else None
            ),
            "git_commit": commit,
            "git_commit_short": short_commit,
            "git_branch": _git(
                "rev-parse",
                "--abbrev-ref",
                "HEAD",
            ),
            "working_tree_dirty": bool(
                dirty_paths
            ),
            "dirty_entry_count": len(dirty_paths),
            "dirty_paths": sorted(
                dirty_paths
            ),
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": (
                os.environ.get("PROCESSOR_IDENTIFIER")
                or platform.processor()
            ),
            "cpu_logical_count": os.cpu_count(),
            "memory_total_bytes": memory_bytes,
            "memory_total_gib": (
                round(
                    memory_bytes / (1024 ** 3),
                    2,
                )
                if memory_bytes
                else None
            ),
        },
        "runtime": {
            "python_executable": sys.executable,
            "python_version": platform.python_version(),
            "python_implementation": (
                platform.python_implementation()
            ),
            "python_build": list(
                platform.python_build()
            ),
        },
        "tools": {
            "pytest": _tool_version("pytest"),
            "cryptography": _tool_version(
                "cryptography"
            ),
            "jsonschema": _tool_version(
                "jsonschema"
            ),
        },
        "inputs": collect_input_hashes(),
    }


def run(
    out_dir=None,
    *,
    timestamp=None,
):
    manifest = collect_env_manifest(
        timestamp=timestamp
    )

    if out_dir is not None:
        write_json(
            Path(out_dir) / "env_manifest.json",
            manifest,
        )

    return manifest


if __name__ == "__main__":
    run(DEFAULT_ARTIFACT_DIR)
