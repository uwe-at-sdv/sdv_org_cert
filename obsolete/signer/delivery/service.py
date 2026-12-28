"""Delivery-order orchestration between verified public requests and the local signer."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from sdv.org.signer.delivery.auth import RequestSignatureVerifier, validate_request_timestamp
from sdv.org.signer.delivery.common.messages import (
	ErrorCode as PublicErrorCode,
	Operation,
	RequestPickupSshCertificate,
	RequestSubmitSshCertificate,
	ResponseError,
	ResponsePickupProcessing,
	ResponsePickupReady,
)
from sdv.org.signer.delivery.local_signer_client import LocalSignerClientError
from sdv.org.signer.delivery.order import AuthorizedCertificateOrder
from sdv.org.signer.delivery.order_store import (
	DeliveryOrder,
	DeliveryOrderStatus,
	DeliveryOrderStore,
	RegistrationResult,
	SigningDispatchDisposition,
)
from sdv.org.signer.local_protocol import (
	LocalResponseCertificateReady,
	LocalResponseCertificateContentReady,
	LocalResponseError,
	LocalResponseFetchCertificate,
	LocalResponseGenCertificate,
	LocalResponseProcessing,
)


class SignerSubmitter(Protocol):
	"""The small part of ``LocalSignerClient`` used by Delivery orchestration."""

	def submit(
		self,
		order: AuthorizedCertificateOrder,
		*,
		order_id: str,
	) -> LocalResponseGenCertificate:
		"""Submit one Delivery-authorized order to the local signer."""

	def fetch_certificate(self, *, order_id: str) -> LocalResponseFetchCertificate:
		"""Fetch one ready certificate through the signer-owned local boundary."""


class ProcessDisposition(StrEnum):
	"""Outcome of one best-effort attempt to process a Delivery order."""

	READY = "ready"
	PROCESSING = "processing"
	FAILED = "failed"
	RETRY_LATER = "retry_later"
	NOT_FOUND = "not_found"
	PICKED_UP = "picked_up"
	EXPIRED = "expired"


@dataclass(frozen=True)
class ProcessResult:
	"""The current state after attempting to advance one Delivery order."""

	disposition: ProcessDisposition
	order: DeliveryOrder | None


class DeliveryService:
	"""Coordinates persistent Delivery orders with the idempotent local signer."""

	def __init__(
		self,
		order_store: DeliveryOrderStore,
		signer_client: SignerSubmitter,
		*,
		order_retention_sec: int,
		signature_verifier: RequestSignatureVerifier,
		max_request_drift_sec: int,
	) -> None:
		if order_retention_sec < 1:
			raise ValueError("order_retention_sec must be positive")
		if max_request_drift_sec < 0:
			raise ValueError("max_request_drift_sec must not be negative")
		self._order_store = order_store
		self._signer_client = signer_client
		self._order_retention_sec = order_retention_sec
		self._signature_verifier = signature_verifier
		self._max_request_drift_sec = max_request_drift_sec

	def accept_verified_request(self, request: RequestSubmitSshCertificate) -> RegistrationResult:
		"""Persist a public request whose client signature was verified by the caller."""
		return self._order_store.register_verified_request(
			request,
			retention_sec=self._order_retention_sec,
		)

	def submit_request(
		self,
		request: RequestSubmitSshCertificate,
		*,
		now: int | None = None,
	) -> RegistrationResult:
		"""Authenticate, timestamp-check and persist one public certificate request.

		A known request with identical signed fields is a safe retry even after its
		timestamp window has elapsed.  A newly seen request must pass the timestamp
		check before it can create any durable state.
		"""
		self._signature_verifier.verify(request)
		existing = self._order_store.find_by_retry_identity(
			request.client_key_id,
			request.request_id,
		)
		if existing is not None:
			return self.accept_verified_request(request)
		validate_request_timestamp(
			request,
			max_drift_sec=self._max_request_drift_sec,
			now=now,
		)
		return self.accept_verified_request(request)

	def process_order(self, order_id: str) -> ProcessResult:
		"""Advance one accepted order through the idempotent local signer boundary.

		A local transport failure is intentionally non-terminal.  The order stays
		``signing`` and a later call may safely submit it again under the same ID.
		"""
		dispatch = self._order_store.begin_signing_dispatch(order_id)
		if dispatch.disposition is SigningDispatchDisposition.NOT_FOUND:
			return ProcessResult(ProcessDisposition.NOT_FOUND, None)
		assert dispatch.order is not None
		if dispatch.disposition is SigningDispatchDisposition.READY:
			return ProcessResult(ProcessDisposition.READY, dispatch.order)
		if dispatch.disposition is SigningDispatchDisposition.FAILED:
			return ProcessResult(ProcessDisposition.FAILED, dispatch.order)
		if dispatch.disposition is SigningDispatchDisposition.PICKED_UP:
			return ProcessResult(ProcessDisposition.PICKED_UP, dispatch.order)
		if dispatch.disposition is SigningDispatchDisposition.EXPIRED:
			return ProcessResult(ProcessDisposition.EXPIRED, dispatch.order)
		assert dispatch.disposition is SigningDispatchDisposition.DISPATCH

		try:
			response = self._signer_client.submit(
				dispatch.order.authorized_order,
				order_id=dispatch.order.order_id,
			)
		except LocalSignerClientError:
			return ProcessResult(ProcessDisposition.RETRY_LATER, dispatch.order)

		if isinstance(response, LocalResponseCertificateReady):
			ready = self._order_store.mark_ready(
				order_id,
				response.artifact_id,
				response.fingerprint,
			)
			return ProcessResult(ProcessDisposition.READY, ready)
		if isinstance(response, LocalResponseProcessing):
			return ProcessResult(ProcessDisposition.PROCESSING, dispatch.order)
		assert isinstance(response, LocalResponseError)
		failed = self._order_store.mark_failed(
			order_id,
			response.error_code.value,
			response.message,
		)
		return ProcessResult(ProcessDisposition.FAILED, failed)

	def pickup_request(
		self,
		request: RequestPickupSshCertificate,
		*,
		now: int | None = None,
	) -> ResponsePickupProcessing | ResponsePickupReady | ResponseError:
		"""Authenticate and retrieve a certificate owned by the requesting client.

		A pickup is read-only, so replay cannot cause a second signing operation or
		state transition.  It is nevertheless separately signed and timestamped to
		prevent an untrusted party from polling an opaque order ID.
		"""
		self._signature_verifier.verify(request)
		validate_request_timestamp(request, max_drift_sec=self._max_request_drift_sec, now=now)
		order = self._order_store.get(request.order_id)
		if order is None or order.client_key_id != request.client_key_id:
			return ResponseError(
				request.request_id,
				Operation.PICKUP_SSH_CERTIFICATE,
				PublicErrorCode.ORDER_NOT_FOUND,
				"order_id is unknown",
				order_id=request.order_id,
			)
		if order.status in {DeliveryOrderStatus.ACCEPTED, DeliveryOrderStatus.SIGNING}:
			return ResponsePickupProcessing(request.request_id, request.order_id)
		if order.status is not DeliveryOrderStatus.READY:
			return ResponseError(
				request.request_id,
				Operation.PICKUP_SSH_CERTIFICATE,
				PublicErrorCode.SIGNING_FAILED,
				order.error_message or "certificate is unavailable",
				order_id=request.order_id,
			)
		try:
			response = self._signer_client.fetch_certificate(order_id=request.order_id)
		except LocalSignerClientError:
			return ResponsePickupProcessing(request.request_id, request.order_id)
		if isinstance(response, LocalResponseProcessing):
			return ResponsePickupProcessing(request.request_id, request.order_id)
		if isinstance(response, LocalResponseCertificateContentReady):
			return ResponsePickupReady(
				request.request_id,
				request.order_id,
				response.certificate,
				response.fingerprint,
			)
		assert isinstance(response, LocalResponseError)
		return ResponseError(
			request.request_id,
			Operation.PICKUP_SSH_CERTIFICATE,
			PublicErrorCode.SIGNING_FAILED,
			"certificate is unavailable",
			order_id=request.order_id,
		)
