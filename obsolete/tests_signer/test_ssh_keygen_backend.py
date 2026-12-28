"""Local integration test documenting the intended ssh-keygen backend call."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest


SSH_KEYGEN = shutil.which("ssh-keygen")


def _run_ssh_keygen(*args: str) -> subprocess.CompletedProcess[str]:
	assert SSH_KEYGEN is not None
	return subprocess.run(
		[SSH_KEYGEN, *args],
		check=True,
		capture_output=True,
		text=True,
	)


@pytest.mark.skipif(SSH_KEYGEN is None, reason="ssh-keygen is not installed")
def test_ssh_keygen_can_create_restricted_user_certificate(tmp_path: Path) -> None:
	"""A signer adapter can create a certificate with explicit extensions only."""
	ca_key = tmp_path / "test_ca"
	user_key = tmp_path / "test_user"
	_run_ssh_keygen("-q", "-t", "ed25519", "-N", "", "-f", str(ca_key))
	_run_ssh_keygen("-q", "-t", "ed25519", "-N", "", "-f", str(user_key))

	_run_ssh_keygen(
		"-q",
		"-s", str(ca_key),
		"-I", "sdv_test_uwe_certificate",
		"-V", "+1h",
		"-n", "uwe",
		"-O", "clear",
		"-O", "permit-pty",
		"-O", "permit-agent-forwarding",
		str(user_key.with_suffix(".pub")),
	)

	certificate = user_key.with_name("test_user-cert.pub")
	inspection = _run_ssh_keygen("-L", "-f", str(certificate)).stdout
	assert "Type: ssh-ed25519-cert-v01@openssh.com user certificate" in inspection
	assert "uwe" in inspection
	assert "permit-pty" in inspection
	assert "permit-agent-forwarding" in inspection
	assert "permit-port-forwarding" not in inspection
	assert "permit-X11-forwarding" not in inspection
	assert "permit-user-rc" not in inspection
