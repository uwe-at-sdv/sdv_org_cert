"""Signer-owned atomic artifact storage.

Artifact names are random service-generated identifiers.  No caller-supplied
path is ever interpreted below this directory.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final


_ARTIFACT_SUFFIX: Final = ".pub"


class ArtifactSpoolError(RuntimeError):
	"""An artifact could not be safely published or read."""


@dataclass(frozen=True)
class PublishedArtifact:
	"""The non-secret identity and digest of an atomically published artifact."""

	artifact_id: str
	fingerprint: str


class ArtifactSpool:
	"""A private directory which atomically publishes certificate artifacts."""

	def __init__(self, root: Path) -> None:
		root.mkdir(mode=0o700, parents=True, exist_ok=True)
		if root.is_symlink() or not root.is_dir():
			raise ArtifactSpoolError(f"artifact spool {root} is not a directory")
		self._root = root

	def _path(self, artifact_id: str) -> Path:
		if not artifact_id.isascii() or not artifact_id.replace("_", "").replace("-", "").isalnum():
			raise ArtifactSpoolError("artifact ID contains unsafe path characters")
		return self._root / f"{artifact_id}{_ARTIFACT_SUFFIX}"

	def publish(self, artifact_id: str, content: bytes) -> PublishedArtifact:
		"""Atomically create and publish a new certificate artifact."""
		if not content:
			raise ValueError("artifact content must not be empty")
		final_path = self._path(artifact_id)
		fd, temporary_name = tempfile.mkstemp(prefix=".artifact-", suffix=".tmp", dir=self._root)
		temporary_path = Path(temporary_name)
		try:
			with os.fdopen(fd, "wb") as artifact_file:
				artifact_file.write(content)
				artifact_file.flush()
				os.fsync(artifact_file.fileno())
			try:
				os.link(temporary_path, final_path)
			except FileExistsError as exc:
				raise ArtifactSpoolError("generated duplicate artifact ID") from exc
			temporary_path.unlink()
		except BaseException:
			try:
				temporary_path.unlink()
			except FileNotFoundError:
				pass
			raise
		return PublishedArtifact(
			artifact_id=artifact_id,
			fingerprint=f"SHA256:{hashlib.sha256(content).hexdigest()}",
		)

	def read(self, artifact_id: str) -> bytes:
		"""Read one published regular artifact without following a symlink."""
		path = self._path(artifact_id)
		fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
		try:
			file_stat = os.fstat(fd)
			if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
				raise ArtifactSpoolError("artifact is not a private regular file")
			with os.fdopen(fd, "rb") as artifact_file:
				fd = -1
				return artifact_file.read()
		finally:
			if fd >= 0:
				os.close(fd)

	def fingerprint(self, artifact_id: str) -> str | None:
		"""Return an artifact digest, or ``None`` when the artifact is absent."""
		try:
			content = self.read(artifact_id)
		except FileNotFoundError:
			return None
		return f"SHA256:{hashlib.sha256(content).hexdigest()}"
