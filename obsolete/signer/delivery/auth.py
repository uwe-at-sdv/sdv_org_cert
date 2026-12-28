"""Public-request authentication primitives for the SDV Delivery Service."""

from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path
from typing import Final, Protocol

from sdv.org.signer.delivery.common.messages import PublicRequest
from sdv.org.signer.trusted_file import TrustedFileError, read_trusted_text


SSHSIG_NAMESPACE: Final = "sdv-delivery-cert-v1"
DEFAULT_ALLOWED_SIGNERS_PATH: Final = Path("/etc/sdv/signer/delivery/allowed_signers")


class RequestAuthenticationError(ValueError):
	"""A submitted public request has no valid Delivery-client authentication."""


class RequestTimestampError(RequestAuthenticationError):
	"""A new request's timestamp is outside the configured acceptance window."""


class RequestSignatureVerifier(Protocol):
	"""Verifies the client signature over a canonical public request."""

	def verify(self, request: PublicRequest) -> None:
		"""Raise ``RequestAuthenticationError`` unless the request is authentic."""


class SshSignatureVerifier:
	"""Verify SSHSIG envelopes against a fixed root-owned allowed-signers file."""

	def __init__(
		self,
		ssh_keygen_path: Path,
		allowed_signers_path: Path = DEFAULT_ALLOWED_SIGNERS_PATH,
		*,
		expected_uid: int = 0,
		expected_gid: int = 0,
	) -> None:
		if not ssh_keygen_path.is_absolute():
			raise ValueError("ssh_keygen_path must be absolute")
		if not allowed_signers_path.is_absolute():
			raise ValueError("allowed_signers_path must be absolute")
		try:
			# Validate ownership and metadata without interpreting registry syntax;
			# ssh-keygen owns the latter when it performs the actual verification.
			read_trusted_text(
				allowed_signers_path,
				expected_uid=expected_uid,
				expected_gid=expected_gid,
			)
		except (OSError, TrustedFileError) as exc:
			raise RequestAuthenticationError(
				f"allowed-signers registry is unsafe: {exc}"
			) from exc
		self._ssh_keygen_path = ssh_keygen_path
		self._allowed_signers_path = allowed_signers_path

	def verify(self, request: PublicRequest) -> None:
		"""Verify one armored SSHSIG request signature in a fixed namespace."""
		try:
			signature = request.signature.encode("ascii")
		except UnicodeEncodeError as exc:
			raise RequestAuthenticationError("request signature is not ASCII SSHSIG text") from exc
		with tempfile.TemporaryDirectory(prefix="sdv-delivery-sshsig-") as temporary_dir_name:
			temporary_dir = Path(temporary_dir_name)
			signature_path = temporary_dir / "request.sig"
			signature_path.write_bytes(signature)
			result = subprocess.run(
				[
					str(self._ssh_keygen_path),
					"-Y", "verify",
					"-f", str(self._allowed_signers_path),
					"-I", request.client_key_id,
					"-n", SSHSIG_NAMESPACE,
					"-s", str(signature_path),
				],
				input=request.canonical_unsigned_bytes(),
				stdout=subprocess.DEVNULL,
				stderr=subprocess.DEVNULL,
				check=False,
			)
		if result.returncode != 0:
			raise RequestAuthenticationError("request SSH signature verification failed")


def validate_request_timestamp(
	request: PublicRequest,
	*,
	max_drift_sec: int,
	now: int | None = None,
) -> None:
	"""Require a new public request timestamp within a symmetric drift window."""
	if max_drift_sec < 0:
		raise ValueError("max_drift_sec must not be negative")
	current_time = int(time.time()) if now is None else now
	if abs(current_time - request.timestamp) > max_drift_sec:
		raise RequestTimestampError(
			f"request timestamp drift exceeds {max_drift_sec} seconds"
		)
