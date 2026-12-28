"""Integration tests for the constrained production ssh-keygen adapter."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from sdv.org.signer.signing.artifact_spool import ArtifactSpool
from sdv.org.signer.errors import SigningBackendError
from sdv.org.signer.local_protocol import LocalRequestGenCertificate
from sdv.org.signer.signing.policy import CertificateAuthorization, CertificateProfile
from sdv.org.signer.signing.ssh_keygen_backend import SshKeygenBackend


SSH_KEYGEN = shutil.which("ssh-keygen")


def _run(*args: str) -> subprocess.CompletedProcess[str]:
	assert SSH_KEYGEN is not None
	return subprocess.run(
		[SSH_KEYGEN, *args], check=True, capture_output=True, text=True
	)


def _request(public_key: str) -> LocalRequestGenCertificate:
	return LocalRequestGenCertificate(
		order_id="Jc0P_lYlmnR4w05N56nYQw",
		account="uwe",
		profile="restricted-login",
		public_key=public_key,
		principal="uwe",
		validity_sec=3600,
	)


@pytest.mark.skipif(SSH_KEYGEN is None, reason="ssh-keygen is not installed")
def test_backend_signs_only_policy_selected_extensions(tmp_path: Path) -> None:
	ca_key = tmp_path / "test_ca"
	user_key = tmp_path / "test_user"
	_run("-q", "-t", "ed25519", "-N", "", "-f", str(ca_key))
	_run("-q", "-t", "ed25519", "-N", "", "-f", str(user_key))
	spool = ArtifactSpool(tmp_path / "artifacts")
	backend = SshKeygenBackend(
		Path(SSH_KEYGEN), ca_key, tmp_path / "work", spool
	)
	authorization = CertificateAuthorization(
		account="uwe",
		profile=CertificateProfile(
			name="restricted-login",
			permitted_extensions=frozenset({"permit-pty"}),
		),
	)
	published = backend.sign_to_spool(
		_request(user_key.with_suffix(".pub").read_text(encoding="utf-8").strip()),
		authorization,
		"artifact-example-001",
	)
	certificate_path = tmp_path / "certificate.pub"
	certificate_path.write_bytes(spool.read(published.artifact_id))
	inspection = _run("-L", "-f", str(certificate_path)).stdout
	assert "permit-pty" in inspection
	assert "permit-agent-forwarding" not in inspection
	assert "permit-port-forwarding" not in inspection
	assert "permit-X11-forwarding" not in inspection


@pytest.mark.skipif(SSH_KEYGEN is None, reason="ssh-keygen is not installed")
def test_backend_rejects_malformed_public_key_before_signing(tmp_path: Path) -> None:
	ca_key = tmp_path / "test_ca"
	_run("-q", "-t", "ed25519", "-N", "", "-f", str(ca_key))
	backend = SshKeygenBackend(
		Path(SSH_KEYGEN), ca_key, tmp_path / "work", ArtifactSpool(tmp_path / "artifacts")
	)
	authorization = CertificateAuthorization(
		account="uwe",
		profile=CertificateProfile("restricted-login", frozenset()),
	)
	with pytest.raises(SigningBackendError, match="public key"):
		backend.sign_to_spool(_request("not an ssh public key"), authorization, "artifact-example-001")
