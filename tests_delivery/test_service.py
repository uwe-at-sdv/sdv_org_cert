from __future__ import annotations

from pathlib import Path

import pytest

from sdv.org.signer.delivery.auth import RequestAuthenticationError
from sdv.org.signer.delivery.common.messages import (
	RequestPickupSshCertificate,
	RequestSubmitSshCertificate,
	ResponsePickupReady,
)
from sdv.org.signer.delivery.local_signer_client import LocalSignerClientError
from sdv.org.signer.delivery.order import AuthorizedCertificateOrder
from sdv.org.signer.delivery.order_store import DeliveryOrderStatus, DeliveryOrderStore
from sdv.org.signer.delivery.service import DeliveryService, ProcessDisposition
from sdv.org.signer.errors import ErrorCode
from sdv.org.signer.local_protocol import (
	LocalResponseCertificateReady,
	LocalResponseCertificateContentReady,
	LocalResponseError,
	LocalResponseFetchCertificate,
	LocalResponseGenCertificate,
)


ORDER_ID = "VFxJdn_kdPml2pREsASttB6RjvfcGPcL"


def _request() -> RequestSubmitSshCertificate:
	return RequestSubmitSshCertificate(
		request_id="R7dYhBqN1uWmPzLrXcVtAeGsFjIoQkHl",
		client_key_id="uwe_laptop_2026",
		timestamp=1_797_248_400,
		account="uwe",
		profile="interactive-login",
		public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample uwe@laptop",
		principal="uwe",
		validity_sec=300,
		signature="verified-by-the-caller",
	)


class _SignerClient:
	def __init__(
		self,
		responses: list[LocalResponseGenCertificate | Exception],
		fetch_responses: list[LocalResponseFetchCertificate | Exception] | None = None,
	) -> None:
		self._responses = responses
		self._fetch_responses = fetch_responses or []
		self.calls: list[tuple[AuthorizedCertificateOrder, str]] = []
		self.fetch_calls: list[str] = []

	def submit(
		self,
		order: AuthorizedCertificateOrder,
		*,
		order_id: str,
	) -> LocalResponseGenCertificate:
		self.calls.append((order, order_id))
		response = self._responses.pop(0)
		if isinstance(response, Exception):
			raise response
		return response

	def fetch_certificate(self, *, order_id: str) -> LocalResponseFetchCertificate:
		self.fetch_calls.append(order_id)
		response = self._fetch_responses.pop(0)
		if isinstance(response, Exception):
			raise response
		return response


class _Verifier:
	def __init__(self, error: Exception | None = None) -> None:
		self._error = error
		self.requests: list[RequestSubmitSshCertificate | RequestPickupSshCertificate] = []

	def verify(self, request: RequestSubmitSshCertificate | RequestPickupSshCertificate) -> None:
		self.requests.append(request)
		if self._error is not None:
			raise self._error


def _service(
	tmp_path: Path,
	responses: list[LocalResponseGenCertificate | Exception],
	verifier: _Verifier | None = None,
	fetch_responses: list[LocalResponseFetchCertificate | Exception] | None = None,
) -> tuple[DeliveryService, DeliveryOrderStore, _SignerClient, _Verifier]:
	store = DeliveryOrderStore(tmp_path / "delivery.sqlite", order_id_factory=lambda: ORDER_ID)
	client = _SignerClient(responses, fetch_responses)
	actual_verifier = verifier or _Verifier()
	return (
		DeliveryService(
			store,
			client,
			order_retention_sec=3600,
			signature_verifier=actual_verifier,
			max_request_drift_sec=30,
		),
		store,
		client,
		actual_verifier,
	)


def test_service_accepts_then_signs_one_verified_order(tmp_path: Path) -> None:
	ready = LocalResponseCertificateReady(ORDER_ID, "artifact-example", "SHA256:example")
	service, store, client, _verifier = _service(tmp_path, [ready])
	try:
		accepted = service.accept_verified_request(_request())
		result = service.process_order(accepted.order.order_id)
		assert result.disposition is ProcessDisposition.READY
		assert result.order is not None
		assert result.order.status is DeliveryOrderStatus.READY
		assert result.order.artifact_id == "artifact-example"
		assert client.calls == [(accepted.order.authorized_order, ORDER_ID)]
	finally:
		store.close()


def test_transport_failure_is_non_terminal_and_a_later_attempt_can_succeed(tmp_path: Path) -> None:
	ready = LocalResponseCertificateReady(ORDER_ID, "artifact-example", "SHA256:example")
	service, store, client, _verifier = _service(tmp_path, [LocalSignerClientError("timeout"), ready])
	try:
		accepted = service.accept_verified_request(_request())
		first = service.process_order(accepted.order.order_id)
		second = service.process_order(accepted.order.order_id)
		assert first.disposition is ProcessDisposition.RETRY_LATER
		assert first.order is not None
		assert first.order.status is DeliveryOrderStatus.SIGNING
		assert second.disposition is ProcessDisposition.READY
		assert len(client.calls) == 2
	finally:
		store.close()


def test_signer_error_becomes_a_terminal_delivery_failure(tmp_path: Path) -> None:
	error = LocalResponseError(ORDER_ID, ErrorCode.POLICY_DENIED, "profile denied")
	service, store, _client, _verifier = _service(tmp_path, [error])
	try:
		accepted = service.accept_verified_request(_request())
		result = service.process_order(accepted.order.order_id)
		assert result.disposition is ProcessDisposition.FAILED
		assert result.order is not None
		assert result.order.status is DeliveryOrderStatus.FAILED
		assert result.order.error_code == "POLICY_DENIED"
	finally:
		store.close()


def test_submit_request_authenticates_and_allows_expired_identical_retry(tmp_path: Path) -> None:
	service, store, _client, verifier = _service(tmp_path, [])
	try:
		request = _request()
		first = service.submit_request(request, now=request.timestamp)
		second = service.submit_request(request, now=request.timestamp + 31)
		assert first.order.order_id == second.order.order_id
		assert len(verifier.requests) == 2
	finally:
		store.close()


def test_submit_request_does_not_persist_an_invalid_signature(tmp_path: Path) -> None:
	service, store, _client, _verifier = _service(
		tmp_path,
		[],
		_Verifier(RequestAuthenticationError("invalid test signature")),
	)
	try:
		with pytest.raises(RequestAuthenticationError, match="invalid test signature"):
			service.submit_request(_request(), now=_request().timestamp)
		assert store.find_by_retry_identity("uwe_laptop_2026", _request().request_id) is None
	finally:
		store.close()


def _pickup(*, client_key_id: str = "uwe_laptop_2026") -> RequestPickupSshCertificate:
	return RequestPickupSshCertificate(
		request_id="S8eZhCqN2vXnQaMsYdWuBfHtGjKpRlIm",
		client_key_id=client_key_id,
		timestamp=1_797_248_400,
		order_id=ORDER_ID,
		signature="verified-by-the-caller",
	)


def test_pickup_fetches_ready_certificate_for_its_authenticated_owner(tmp_path: Path) -> None:
	ready = LocalResponseCertificateReady(ORDER_ID, "artifact-example", "SHA256:example")
	fetched = LocalResponseCertificateContentReady(
		ORDER_ID, "ssh-ed25519-cert-v01@openssh.com example", "SHA256:example"
	)
	service, store, client, verifier = _service(tmp_path, [ready], fetch_responses=[fetched])
	try:
		accepted = service.accept_verified_request(_request())
		service.process_order(accepted.order.order_id)
		response = service.pickup_request(_pickup(), now=_pickup().timestamp)
		assert isinstance(response, ResponsePickupReady)
		assert response.certificate == "ssh-ed25519-cert-v01@openssh.com example"
		assert client.fetch_calls == [ORDER_ID]
		assert verifier.requests[-1] == _pickup()
	finally:
		store.close()


def test_pickup_hides_another_clients_order_and_does_not_fetch(tmp_path: Path) -> None:
	ready = LocalResponseCertificateReady(ORDER_ID, "artifact-example", "SHA256:example")
	service, store, client, _verifier = _service(tmp_path, [ready])
	try:
		accepted = service.accept_verified_request(_request())
		service.process_order(accepted.order.order_id)
		response = service.pickup_request(_pickup(client_key_id="other_client"), now=_pickup().timestamp)
		assert response.to_json_object()["error_code"] == "ORDER_NOT_FOUND"
		assert client.fetch_calls == []
	finally:
		store.close()
