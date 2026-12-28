"""Signer-local orchestration, independent of Unix-socket transport."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from sdv.org.signer.signing.artifact_spool import ArtifactSpoolError, PublishedArtifact
from sdv.org.signer.errors import ErrorCode, SigningBackendError
from sdv.org.signer.local_protocol import (
	LocalProtocolError,
	LocalRequestFetchCertificate,
	LocalRequestGenCertificate,
	LocalResponse,
	LocalResponseCertificateContentReady,
	LocalResponseCertificateReady,
	LocalResponseError,
	LocalResponseProcessing,
	parse_local_request_object,
)
from sdv.org.signer.signing.order_store import BeginDisposition, OrderStatus, OrderStoreError, SignerOrderStore
from sdv.org.signer.signing.policy import (
	CertificateAuthorization,
	EntitlementPolicy,
	PolicyDenied,
	authorize_local_certificate_request,
)


INVALID_ORDER_ID = "invalid-order-000"


class LocalSigningBackend(Protocol):
	"""Creates an artifact for one local, policy-authorized signer order."""

	def sign_to_spool(
		self,
		request: LocalRequestGenCertificate,
		authorization: CertificateAuthorization,
		artifact_id: str,
	) -> PublishedArtifact:
		"""Publish the artifact identified by the pre-reserved artifact ID."""


def _untrusted_order_id(value: object) -> str:
	"""Reflect an order ID in an error only if it has the required safe shape."""
	if isinstance(value, dict):
		candidate = value.get("order_id")
		if (
			isinstance(candidate, str)
			and candidate.isascii()
			and 16 <= len(candidate) <= 256
			and candidate.replace("_", "").replace("-", "").isalnum()
		):
			return candidate
	return INVALID_ORDER_ID


class LocalSignerService:
	"""Processes one Delivery-Service order through the signer-local boundary."""

	def __init__(
		self,
		policy: EntitlementPolicy,
		order_store: SignerOrderStore,
		backend: LocalSigningBackend,
		*,
		order_retention_sec: int,
		artifact_reader: Callable[[str], bytes] | None = None,
	) -> None:
		if order_retention_sec < 1:
			raise ValueError("order_retention_sec must be positive")
		self._policy = policy
		self._order_store = order_store
		self._backend = backend
		self._order_retention_sec = order_retention_sec
		self._artifact_reader = artifact_reader

	def close(self) -> None:
		"""Close the SQLite state owned by this service composition."""
		self._order_store.close()

	def _fetch_certificate(self, request: LocalRequestFetchCertificate) -> LocalResponse:
		order = self._order_store.get(request.order_id)
		if order is None:
			return LocalResponseError(request.order_id, ErrorCode.ORDER_NOT_FOUND, "order_id is unknown")
		if order.status is OrderStatus.PROCESSING:
			return LocalResponseProcessing(request.order_id)
		if order.status is not OrderStatus.READY:
			return LocalResponseError(
				request.order_id,
				order.error_code or ErrorCode.SIGNING_FAILED,
				order.error_message or "certificate is no longer available",
			)
		if self._artifact_reader is None or order.artifact_id is None or order.certificate_fingerprint is None:
			return LocalResponseError(request.order_id, ErrorCode.SIGNING_FAILED, "certificate is unavailable")
		try:
			certificate = self._artifact_reader(order.artifact_id).decode("utf-8")
		except (ArtifactSpoolError, OSError, UnicodeDecodeError, ValueError) as exc:
			return LocalResponseError(request.order_id, ErrorCode.SIGNING_FAILED, str(exc))
		return LocalResponseCertificateContentReady(
			request.order_id, certificate, order.certificate_fingerprint
		)

	def handle_request_object(self, value: object) -> LocalResponse:
		"""Handle one decoded local request and return a structured response."""
		order_id = _untrusted_order_id(value)
		try:
			request = parse_local_request_object(value)
			order_id = request.order_id
		except LocalProtocolError as exc:
			return LocalResponseError(order_id, ErrorCode.INVALID_REQUEST, str(exc))
		if isinstance(request, LocalRequestFetchCertificate):
			return self._fetch_certificate(request)
		assert isinstance(request, LocalRequestGenCertificate)

		try:
			authorization = authorize_local_certificate_request(self._policy, request)
		except PolicyDenied as exc:
			return LocalResponseError(order_id, ErrorCode.POLICY_DENIED, str(exc))

		try:
			begin_result = self._order_store.begin_order(
				request,
				retention_sec=self._order_retention_sec,
			)
		except OrderStoreError as exc:
			return LocalResponseError(order_id, ErrorCode.SIGNING_FAILED, str(exc))

		order = begin_result.order
		if begin_result.disposition is BeginDisposition.CONFLICT:
			return LocalResponseError(
				order_id,
				ErrorCode.ORDER_ID_CONFLICT,
				"order_id was previously used for a different local request",
			)
		if begin_result.disposition is BeginDisposition.EXISTING_PROCESSING:
			return LocalResponseProcessing(order_id)
		if begin_result.disposition is BeginDisposition.EXISTING_READY:
			assert order.artifact_id is not None
			assert order.certificate_fingerprint is not None
			return LocalResponseCertificateReady(
				order_id,
				order.artifact_id,
				order.certificate_fingerprint,
			)
		if begin_result.disposition is BeginDisposition.EXISTING_FAILED:
			assert order.error_code is not None
			assert order.error_message is not None
			return LocalResponseError(order_id, order.error_code, order.error_message)
		assert begin_result.disposition is BeginDisposition.NEW
		assert order.artifact_id is not None

		try:
			published = self._backend.sign_to_spool(request, authorization, order.artifact_id)
			if published.artifact_id != order.artifact_id:
				raise SigningBackendError("backend published an artifact under an unexpected ID")
			ready_order = self._order_store.mark_ready(order_id, published.fingerprint)
		except (SigningBackendError, OrderStoreError) as exc:
			try:
				failed_order = self._order_store.mark_failed(
					order_id,
					ErrorCode.SIGNING_FAILED,
					str(exc),
				)
			except OrderStoreError:
				return LocalResponseError(
					order_id,
					ErrorCode.SIGNING_FAILED,
					"signing failed and the order state could not be updated",
				)
			assert failed_order.error_code is not None
			assert failed_order.error_message is not None
			return LocalResponseError(order_id, failed_order.error_code, failed_order.error_message)

		assert ready_order.artifact_id is not None
		assert ready_order.certificate_fingerprint is not None
		return LocalResponseCertificateReady(
			order_id,
			ready_order.artifact_id,
			ready_order.certificate_fingerprint,
		)
