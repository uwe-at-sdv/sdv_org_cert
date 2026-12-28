from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sdv.org.signer.delivery.auth import (
	SSHSIG_NAMESPACE,
	RequestAuthenticationError,
	RequestTimestampError,
	SshSignatureVerifier,
	validate_request_timestamp,
)
from sdv.org.signer.delivery.common.messages import RequestSubmitSshCertificate


SSH_KEYGEN = shutil.which("ssh-keygen")


def _request(**changes: object) -> RequestSubmitSshCertificate:
	values: dict[str, object] = {
		"request_id": "R7dYhBqN1uWmPzLrXcVtAeGsFjIoQkHl",
		"client_key_id": "uwe_laptop_2026",
		"timestamp": 1_797_248_400,
		"account": "uwe",
		"profile": "interactive-login",
		"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@laptop",
		"principal": "uwe",
		"validity_sec": 300,
		"signature": "test signature",
	}
	values.update(changes)
	return RequestSubmitSshCertificate(**values)  # type: ignore[arg-type]


def test_timestamp_validator_accepts_boundary_and_rejects_larger_drift() -> None:
	request = _request(timestamp=100)
	validate_request_timestamp(request, max_drift_sec=30, now=130)
	with pytest.raises(RequestTimestampError, match="drift"):
		validate_request_timestamp(request, max_drift_sec=30, now=131)


@pytest.mark.skipif(SSH_KEYGEN is None, reason="ssh-keygen is not installed")
def test_sshsig_verifier_accepts_registered_key_and_canonical_request(tmp_path: Path) -> None:
	assert SSH_KEYGEN is not None
	private_key_path = tmp_path / "client_key"
	message_path = tmp_path / "message"
	allowed_signers_path = tmp_path / "allowed_signers"
	subprocess.run(
		[SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(private_key_path)],
		check=True,
	)
	public_key = private_key_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
	allowed_signers_path.write_text(f"uwe_laptop_2026 {public_key}\n", encoding="utf-8")
	allowed_signers_path.chmod(0o644)
	request = _request()
	message_path.write_bytes(request.canonical_unsigned_bytes())
	subprocess.run(
		[SSH_KEYGEN, "-Y", "sign", "-f", str(private_key_path), "-n", SSHSIG_NAMESPACE, str(message_path)],
		check=True,
		stdout=subprocess.DEVNULL,
	)
	signed_request = _request(
		signature=message_path.with_name("message.sig").read_text(encoding="ascii"),
	)
	verifier = SshSignatureVerifier(
		Path(SSH_KEYGEN),
		allowed_signers_path,
		expected_uid=os.getuid(),
		expected_gid=os.getgid(),
	)
	verifier.verify(signed_request)
	with pytest.raises(RequestAuthenticationError, match="verification failed"):
		verifier.verify(_request(signature=signed_request.signature, principal="other"))
