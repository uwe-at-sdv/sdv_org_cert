from __future__ import annotations

from pathlib import Path

import pytest

from sdv.org.signer.signing.artifact_spool import ArtifactSpool
from sdv.org.signer.errors import ErrorCode
from sdv.org.signer.local_protocol import LocalRequestGenCertificate
from sdv.org.signer.signing.order_store import (
	BeginDisposition,
	OrderStatus,
	OrderStoreError,
	SignerOrderStore,
	request_fingerprint,
)


def _request(**changes: object) -> LocalRequestGenCertificate:
	values: dict[str, object] = {
		"order_id": "server-order-001",
		"account": "uwe",
		"profile": "interactive-login",
		"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@laptop",
		"principal": "uwe",
		"validity_sec": 3600,
	}
	values.update(changes)
	return LocalRequestGenCertificate(**values)  # type: ignore[arg-type]


def test_new_order_receives_server_generated_ids_and_persists(tmp_path: Path) -> None:
	with SignerOrderStore(
		tmp_path / "state.sqlite",
		artifact_id_factory=lambda: "server-artifact-001",
	) as store:
		result = store.begin_order(_request(), now=1000, retention_sec=3600)
		assert result.disposition is BeginDisposition.NEW
		assert result.order.order_id == _request().order_id
		assert result.order.artifact_id == "server-artifact-001"
		assert result.order.status is OrderStatus.PROCESSING
		assert result.order.expires_at == 4600
		assert result.order.request_fingerprint == request_fingerprint(_request())


def test_same_retry_key_and_same_semantics_is_idempotent(tmp_path: Path) -> None:
	with SignerOrderStore(tmp_path / "state.sqlite") as store:
		first = store.begin_order(_request(), now=1000)
		second = store.begin_order(_request(), now=1001)
		assert first.order.order_id == second.order.order_id
		assert second.disposition is BeginDisposition.EXISTING_PROCESSING


def test_same_retry_key_with_changed_request_is_conflict(tmp_path: Path) -> None:
	with SignerOrderStore(tmp_path / "state.sqlite") as store:
		store.begin_order(_request(), now=1000)
		conflict = store.begin_order(_request(validity_sec=7200), now=1001)
		assert conflict.disposition is BeginDisposition.CONFLICT


def test_terminal_order_is_returned_for_safe_retry(tmp_path: Path) -> None:
	with SignerOrderStore(tmp_path / "state.sqlite") as store:
		order = store.begin_order(_request(), now=1000).order
		ready = store.mark_ready(order.order_id, "SHA256:certificate", now=1002)
		retry = store.begin_order(_request(), now=1003)
		assert ready.status is OrderStatus.READY
		assert retry.disposition is BeginDisposition.EXISTING_READY
		assert retry.order.artifact_id is not None


def test_failed_order_is_persistent_retry_result(tmp_path: Path) -> None:
	with SignerOrderStore(tmp_path / "state.sqlite") as store:
		order = store.begin_order(_request(), now=1000).order
		failed = store.mark_failed(
			order.order_id,
			ErrorCode.SIGNING_FAILED,
			"CA device unavailable",
			now=1002,
		)
		assert failed.status is OrderStatus.FAILED
		assert failed.error_code is ErrorCode.SIGNING_FAILED
		assert store.begin_order(_request(), now=1003).disposition is BeginDisposition.EXISTING_FAILED


def test_only_processing_order_can_transition(tmp_path: Path) -> None:
	with SignerOrderStore(tmp_path / "state.sqlite") as store:
		order = store.begin_order(_request(), now=1000).order
		store.mark_failed(order.order_id, ErrorCode.SIGNING_FAILED, "failed", now=1002)
		with pytest.raises(OrderStoreError, match="processing"):
			store.mark_ready(order.order_id, "SHA256:certificate", now=1003)


def test_restart_recovers_published_artifact_from_reserved_identity(tmp_path: Path) -> None:
	database_path = tmp_path / "state.sqlite"
	spool = ArtifactSpool(tmp_path / "artifacts")
	with SignerOrderStore(
		database_path,
		artifact_id_factory=lambda: "server-artifact-001",
	) as store:
		order = store.begin_order(_request(), now=1000).order
		assert order.artifact_id is not None
		spool.publish(order.artifact_id, b"certificate")

	with SignerOrderStore(database_path) as restarted_store:
		recovered = restarted_store.recover_interrupted_orders(spool.fingerprint, now=1002)
		assert len(recovered) == 1
		assert recovered[0].status is OrderStatus.READY
		assert recovered[0].artifact_id == "server-artifact-001"


def test_restart_marks_missing_processing_artifact_as_failed(tmp_path: Path) -> None:
	database_path = tmp_path / "state.sqlite"
	with SignerOrderStore(database_path) as store:
		store.begin_order(_request(), now=1000)

	with SignerOrderStore(database_path) as restarted_store:
		recovered = restarted_store.recover_interrupted_orders(lambda artifact_id: None, now=1002)
		assert recovered[0].status is OrderStatus.FAILED
