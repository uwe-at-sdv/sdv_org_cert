from __future__ import annotations

from pathlib import Path

import pytest

from sdv.org.signer.signing.artifact_spool import ArtifactSpool, ArtifactSpoolError


def test_spool_publishes_and_reads_one_artifact(tmp_path: Path) -> None:
	spool = ArtifactSpool(tmp_path / "artifacts")
	published = spool.publish("artifact-example-001", b"ssh-ed25519-cert-v01@openssh.com example")
	assert published.fingerprint.startswith("SHA256:")
	assert spool.read(published.artifact_id) == b"ssh-ed25519-cert-v01@openssh.com example"


def test_spool_rejects_path_like_artifact_id(tmp_path: Path) -> None:
	spool = ArtifactSpool(tmp_path / "artifacts")
	with pytest.raises(ArtifactSpoolError, match="unsafe"):
		spool.read("../not-an-artifact")
