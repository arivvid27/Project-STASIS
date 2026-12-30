"""Every test runs under a valid, all-features license issued by a throwaway key, with the strict gate on.

The product runs in open mode without a license; the tests turn on STASIS_REQUIRE_LICENSE so they
exercise the signed-license path (and its refusals) rather than the open fallback. tests/test_open_mode.py
switches it back off.
"""

import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import license as lic  # noqa: E402
from core import license_pubkey  # noqa: E402


def _public_hex(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _signed(private, kind, licensee, contact, expires=None, trial_days=None, use_by=None, machine=None,
            features=None, max_agents=None, today=None):
    """Sign a license without the vendor generator (which is kept out of the repo)."""
    import base64
    import uuid

    payload = {
        "v": lic.SCHEMA, "product": lic.PRODUCT, "id": str(uuid.uuid4()), "type": kind,
        "licensee": licensee, "contact": contact, "issued": (today or datetime.now(timezone.utc).date()).isoformat(),
        "expires": expires, "features": sorted(lic.FEATURES if features is None else features),
        "max_agents": max_agents, "machine": machine,
    }
    if kind == "trial":
        payload["trial_days"] = trial_days or 30
        payload["use_by"] = use_by
    lic._parse_license(payload)
    return {"payload": payload, "signature": base64.b64encode(private.sign(lic.canonical(payload))).decode()}


@pytest.fixture(autouse=True)
def licensed(tmp_path, monkeypatch):
    """Install a test signing key and an all-features perpetual license; returns an issuer."""
    private = Ed25519PrivateKey.generate()
    monkeypatch.setattr(license_pubkey, "PUBLIC_KEY_HEX", _public_hex(private))
    monkeypatch.setenv("STASIS_STATE_DIR", str(tmp_path / "lic-state"))
    monkeypatch.setenv(lic.REQUIRE_ENV, "1")
    monkeypatch.setattr(lic, "DEFAULT_LICENSE_PATH", tmp_path / "no-default-license.json")
    lic.reset_for_tests()

    counter = iter(range(1000))

    def issue(kind="commercial", install=True, key=None, **kw):
        """Sign a license; by default also point Stasis at it and reload."""
        if kind == "commercial":
            kw.setdefault("expires", (datetime.now(timezone.utc).date() + timedelta(days=365)).isoformat())
        doc = _signed(key or private, kind, kw.pop("licensee", "Test Co"), kw.pop("contact", "t@example.com"), **kw)
        path = tmp_path / f"license-{next(counter)}.json"
        import json

        path.write_text(json.dumps(doc))
        if install:
            monkeypatch.setenv("STASIS_LICENSE", str(path))
            lic.reset_for_tests()
        return path

    issue.private = private
    issue()
    yield issue
    lic.reset_for_tests()


@pytest.fixture(autouse=True)
def _keep_capabilities(monkeypatch):
    """main() drops CAP_BPF/CAP_PERFMON from the process that runs it. Run in-process as root, that would leave
    every later test unable to start a kernel helper, so the drop is stubbed (test_privs.py covers it)."""
    from core import privs

    monkeypatch.setattr(privs, "drop_helper_caps", lambda: [])


def pytest_terminal_summary(terminalreporter):
    """On GitHub Actions, name each failure in an annotation: readable without downloading the job log."""
    if not os.environ.get("GITHUB_ACTIONS"):
        return
    for report in terminalreporter.stats.get("failed", []) + terminalreporter.stats.get("error", []):
        crash = getattr(report.longrepr, "reprcrash", None)
        detail = (crash.message if crash else str(report.longrepr))[:900]
        detail = detail.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        terminalreporter.write_line(f"\n::error title={report.nodeid.replace(',', ';')}::{detail}")

