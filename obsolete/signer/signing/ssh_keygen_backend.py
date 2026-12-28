"""Constrained ``ssh-keygen`` adapter for SSH user certificates.

The adapter receives a policy-authorized request and a pre-reserved artifact
ID.  It never interprets request data as a command, path or option name.
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Final

from sdv.org.signer.signing.artifact_spool import ArtifactSpool, PublishedArtifact
from sdv.org.signer.errors import SigningBackendError
from sdv.org.signer.local_protocol import LocalRequestGenCertificate
from sdv.org.signer.signing.policy import CertificateAuthorization


_EXTENSION_ORDER: Final = (
	"permit-X11-forwarding",
	"permit-agent-forwarding",
	"permit-port-forwarding",
	"permit-pty",
	"permit-user-rc",
)


class SshKeygenBackend:
	"""Create one SSH user certificate through a fixed ``ssh-keygen`` binary."""

	def __init__(
		self,
		ssh_keygen_path: Path,
		ca_key_path: Path,
		work_dir: Path,
		spool: ArtifactSpool,
	) -> None:
		if not ssh_keygen_path.is_absolute():
			raise ValueError("ssh_keygen_path must be absolute")
		if not ca_key_path.is_absolute():
			raise ValueError("ca_key_path must be absolute")
		work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
		if work_dir.is_symlink() or not work_dir.is_dir():
			raise ValueError("work_dir must be a non-symlink directory")
		self._ssh_keygen_path = ssh_keygen_path
		self._ca_key_path = ca_key_path
		self._work_dir = work_dir
		self._spool = spool

	def _run(self, *args: str) -> subprocess.CompletedProcess[bytes]:
		return subprocess.run(
			[str(self._ssh_keygen_path), *args],
			stdin=subprocess.DEVNULL,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			check=False,
		)

	def sign_to_spool(
		self,
		request: LocalRequestGenCertificate,
		authorization: CertificateAuthorization,
		artifact_id: str,
	) -> PublishedArtifact:
		"""Create a policy-constrained certificate and publish it atomically."""
		with tempfile.TemporaryDirectory(dir=self._work_dir, prefix="sign-") as temporary_dir_name:
			temporary_dir = Path(temporary_dir_name)
			public_key_path = temporary_dir / "request.pub"
			public_key_path.write_text(request.public_key + "\n", encoding="utf-8")

			key_check = self._run("-l", "-f", str(public_key_path))
			if key_check.returncode != 0:
				raise SigningBackendError("public key is not accepted by ssh-keygen")

			arguments = [
				"-q",
				"-s", str(self._ca_key_path),
				"-I", f"sdv_{request.account}_{artifact_id}",
				"-V", f"+{request.validity_sec}s",
				"-n", request.principal,
				"-O", "clear",
			]
			for extension in _EXTENSION_ORDER:
				if extension in authorization.profile.permitted_extensions:
					arguments.extend(("-O", extension))
			arguments.append(str(public_key_path))
			result = self._run(*arguments)
			if result.returncode != 0:
				raise SigningBackendError("ssh-keygen could not create the certificate")

			certificate_path = temporary_dir / "request-cert.pub"
			try:
				certificate = certificate_path.read_bytes()
			except OSError as exc:
				raise SigningBackendError("ssh-keygen did not create its certificate output") from exc
			return self._spool.publish(artifact_id, certificate)
