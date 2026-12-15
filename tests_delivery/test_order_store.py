from __future__ import annotations

from pathlib import Path

import pytest

from sdv.org.signer.delivery.order_store import (
	DeliveryOrderStatus,
	DeliveryOrderStore,
	DeliveryOrderStoreError,
	RegistrationDisposition,
	SigningDispatchDisposition,
)
from sdv.org.signer.delivery.common.messages import RequestSubmitSshCertificate


ORDER_ID = "K7dYhBqN1uWmPzLrXcVtAeGsFjIoQkHl"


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
		"signature": "first-signature",
	}
	values.update(changes)
	return RequestSubmitSshCertificate(**values)  # type: ignore[arg-type]


def _store(tmp_path: Path) -> DeliveryOrderStore:
	return DeliveryOrderStore(tmp_path / "delivery.sqlite", order_id_factory=lambda: ORDER_ID)


def test_verified_request_creates_delivery_order_and_safe_retry_returns_it(tmp_path: Path) -> None:
	with _store(tmp_path) as store:
		first = store.register_verified_request(_request(), retention_sec=3600, now=100)
		second = store.register_verified_request(_request(), retention_sec=3600, now=101)
		assert first.disposition is RegistrationDisposition.NEW
		assert second.disposition is RegistrationDisposition.EXISTING
		assert first.order.order_id == ORDER_ID
		assert second.order.order_id == ORDER_ID
		assert first.order.status is DeliveryOrderStatus.ACCEPTED
		assert first.order.authorized_order.account == "uwe"
		assert first.order.expires_at == 3700


def test_resigned_identical_request_is_a_safe_retry(tmp_path: Path) -> None:
	with _store(tmp_path) as store:
		store.register_verified_request(_request(), retention_sec=3600, now=100)
		result = store.register_verified_request(
			_request(signature="same request, independently re-signed"),
			retention_sec=3600,
			now=101,
		)
		assert result.disposition is RegistrationDisposition.EXISTING


def test_same_retry_identity_with_changed_signed_data_is_a_conflict(tmp_path: Path) -> None:
	with _store(tmp_path) as store:
		store.register_verified_request(_request(), retention_sec=3600, now=100)
		result = store.register_verified_request(
			_request(validity_sec=301), retention_sec=3600, now=101
		)
		assert result.disposition is RegistrationDisposition.CONFLICT
		assert result.order.order_id == ORDER_ID


def test_signing_order_may_be_safely_redispatched_after_a_delivery_crash(tmp_path: Path) -> None:
	with _store(tmp_path) as store:
		store.register_verified_request(_request(), retention_sec=3600, now=100)
		first = store.begin_signing_dispatch(ORDER_ID)
		second = store.begin_signing_dispatch(ORDER_ID)
		assert first.disposition is SigningDispatchDisposition.DISPATCH
		assert first.order is not None
		assert first.order.status is DeliveryOrderStatus.SIGNING
		assert second.disposition is SigningDispatchDisposition.DISPATCH


def test_ready_and_failed_are_terminal_results_of_a_claimed_order(tmp_path: Path) -> None:
	with _store(tmp_path) as store:
		store.register_verified_request(_request(), retention_sec=3600, now=100)
		store.begin_signing_dispatch(ORDER_ID)
		ready = store.mark_ready(ORDER_ID, "artifact-example", "SHA256:example", now=102)
		assert ready.status is DeliveryOrderStatus.READY
		assert ready.artifact_id == "artifact-example"
		assert store.begin_signing_dispatch(ORDER_ID).disposition is SigningDispatchDisposition.READY
		with pytest.raises(DeliveryOrderStoreError, match="signing"):
			store.mark_failed(ORDER_ID, "SIGNING_FAILED", "too late")


def test_unknown_order_cannot_be_completed(tmp_path: Path) -> None:
	with _store(tmp_path) as store:
		assert store.begin_signing_dispatch("unknown").disposition is SigningDispatchDisposition.NOT_FOUND
		with pytest.raises(DeliveryOrderStoreError, match="signing"):
			store.mark_ready("unknown", "artifact", "SHA256:example")
