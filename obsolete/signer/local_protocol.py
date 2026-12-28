"""Versioned protocol used only between Delivery Service and Signer Service.

The Delivery Service has already authenticated the remote client before it
creates one of these requests.  The signer authenticates the Delivery Service
as its Unix-socket peer and does not receive remote client credentials.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, TypeAlias

from sdv.org.signer.errors import ErrorCode


LOCAL_PROTOCOL_NAME: Final = "sdv-signer-local"
LOCAL_PROTOCOL_VERSION: Final = "1.0.0"

_IDENTIFIER_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_ORDER_ID_RE: Final = re.compile(r"[A-Za-z0-9_-]{16,256}\Z")


class LocalOperation(StrEnum):
	"""Operations offered by the signer-local protocol."""

	SIGN_SSH_USER_CERTIFICATE = "sign_ssh_user_certificate"
	FETCH_CERTIFICATE = "fetch_certificate"


class LocalResponseStatus(StrEnum):
	"""States returned by the signer-local protocol."""

	PROCESSING = "processing"
	READY = "ready"
	ERROR = "error"


class LocalProtocolError(ValueError):
	"""A value cannot be represented by a signer-local protocol type."""


def _require_exact_keys(value: object, required: frozenset[str]) -> dict[str, object]:
	if not isinstance(value, dict):
		raise LocalProtocolError("local protocol message must be a JSON object")
	keys = frozenset(value)
	if keys != required:
		raise LocalProtocolError(
			f"unexpected local protocol fields; missing={sorted(required - keys)}, "
			f"unknown={sorted(keys - required)}"
		)
	return value


def _require_string(value: object, field_name: str) -> str:
	if not isinstance(value, str):
		raise LocalProtocolError(f"{field_name} must be a string")
	return value


def _require_identifier(value: object, field_name: str) -> str:
	result = _require_string(value, field_name)
	if not _IDENTIFIER_RE.fullmatch(result):
		raise LocalProtocolError(f"{field_name} is not a valid identifier")
	return result


def _require_order_id(value: object) -> str:
	result = _require_string(value, "order_id")
	if not _ORDER_ID_RE.fullmatch(result):
		raise LocalProtocolError("order_id is not a valid opaque identifier")
	return result


def _require_int(value: object, field_name: str) -> int:
	if not isinstance(value, int) or isinstance(value, bool):
		raise LocalProtocolError(f"{field_name} must be an integer")
	return value


@dataclass(frozen=True)
class LocalRequestGenCertificate:
	"""A Delivery-Service-authorized request to create one SSH certificate."""

	order_id: str
	account: str
	profile: str
	public_key: str
	principal: str
	validity_sec: int
	operation: LocalOperation = LocalOperation.SIGN_SSH_USER_CERTIFICATE

	def to_json_object(self) -> dict[str, object]:
		"""Return the complete local request as a JSON-compatible object."""
		return {
			"protocol": LOCAL_PROTOCOL_NAME,
			"version": LOCAL_PROTOCOL_VERSION,
			"operation": self.operation.value,
			"order_id": self.order_id,
			"account": self.account,
			"profile": self.profile,
			"public_key": self.public_key,
			"principal": self.principal,
			"validity_sec": self.validity_sec,
		}

	def canonical_bytes(self) -> bytes:
		"""Return the deterministic request representation used for idempotency."""
		return json.dumps(
			self.to_json_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
		).encode("utf-8")

	@classmethod
	def from_json_object(cls, value: object) -> LocalRequestGenCertificate:
		"""Parse one exact version-1 signer-local request."""
		obj = _require_exact_keys(
			value,
			frozenset({
				"protocol", "version", "operation", "order_id", "account", "profile",
				"public_key", "principal", "validity_sec",
			}),
		)
		if obj["protocol"] != LOCAL_PROTOCOL_NAME or obj["version"] != LOCAL_PROTOCOL_VERSION:
			raise LocalProtocolError("unsupported local protocol or version")
		try:
			operation = LocalOperation(_require_string(obj["operation"], "operation"))
		except ValueError as exc:
			raise LocalProtocolError("unsupported local operation") from exc
		if operation is not LocalOperation.SIGN_SSH_USER_CERTIFICATE:
			raise LocalProtocolError("unsupported local operation")
		validity_sec = _require_int(obj["validity_sec"], "validity_sec")
		if validity_sec < 1:
			raise LocalProtocolError("validity_sec must be positive")
		public_key = _require_string(obj["public_key"], "public_key")
		if not public_key:
			raise LocalProtocolError("public_key must not be empty")
		return cls(
			order_id=_require_order_id(obj["order_id"]),
			account=_require_identifier(obj["account"], "account"),
			profile=_require_identifier(obj["profile"], "profile"),
			public_key=public_key,
			principal=_require_identifier(obj["principal"], "principal"),
			validity_sec=validity_sec,
			operation=operation,
		)


@dataclass(frozen=True)
class LocalRequestFetchCertificate:
	"""A Delivery request to retrieve a certificate by its opaque order ID."""

	order_id: str
	operation: LocalOperation = LocalOperation.FETCH_CERTIFICATE

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": LOCAL_PROTOCOL_NAME,
			"version": LOCAL_PROTOCOL_VERSION,
			"operation": self.operation.value,
			"order_id": self.order_id,
		}

	@classmethod
	def from_json_object(cls, value: object) -> LocalRequestFetchCertificate:
		obj = _require_exact_keys(
			value, frozenset({"protocol", "version", "operation", "order_id"})
		)
		if obj["protocol"] != LOCAL_PROTOCOL_NAME or obj["version"] != LOCAL_PROTOCOL_VERSION:
			raise LocalProtocolError("unsupported local protocol or version")
		if obj["operation"] != LocalOperation.FETCH_CERTIFICATE.value:
			raise LocalProtocolError("unsupported local operation")
		return cls(order_id=_require_order_id(obj["order_id"]))


LocalRequest: TypeAlias = LocalRequestGenCertificate | LocalRequestFetchCertificate


def parse_local_request_object(value: object) -> LocalRequest:
	"""Parse one signer-local request by its exact operation symbol."""
	if not isinstance(value, dict):
		raise LocalProtocolError("local protocol message must be a JSON object")
	if value.get("operation") == LocalOperation.SIGN_SSH_USER_CERTIFICATE.value:
		return LocalRequestGenCertificate.from_json_object(value)
	if value.get("operation") == LocalOperation.FETCH_CERTIFICATE.value:
		return LocalRequestFetchCertificate.from_json_object(value)
	raise LocalProtocolError("unsupported local operation")


@dataclass(frozen=True)
class LocalResponseProcessing:
	"""The signer has an existing order which is not terminal yet."""

	order_id: str
	status: LocalResponseStatus = LocalResponseStatus.PROCESSING

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": LOCAL_PROTOCOL_NAME,
			"version": LOCAL_PROTOCOL_VERSION,
			"order_id": self.order_id,
			"status": self.status.value,
		}


@dataclass(frozen=True)
class LocalResponseCertificateReady:
	"""A completed local signing order and its opaque artifact reference."""

	order_id: str
	artifact_id: str
	fingerprint: str
	status: LocalResponseStatus = LocalResponseStatus.READY

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": LOCAL_PROTOCOL_NAME,
			"version": LOCAL_PROTOCOL_VERSION,
			"order_id": self.order_id,
			"status": self.status.value,
			"artifact_id": self.artifact_id,
			"fingerprint": self.fingerprint,
		}


@dataclass(frozen=True)
class LocalResponseCertificateContentReady:
	"""A signer-owned certificate retrieved by Delivery without exposing its path."""

	order_id: str
	certificate: str
	fingerprint: str
	status: LocalResponseStatus = LocalResponseStatus.READY

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": LOCAL_PROTOCOL_NAME,
			"version": LOCAL_PROTOCOL_VERSION,
			"order_id": self.order_id,
			"status": self.status.value,
			"certificate": self.certificate,
			"fingerprint": self.fingerprint,
		}


@dataclass(frozen=True)
class LocalResponseError:
	"""A signer-local error response safe to return to the Delivery Service."""

	order_id: str
	error_code: ErrorCode
	message: str
	status: LocalResponseStatus = LocalResponseStatus.ERROR

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": LOCAL_PROTOCOL_NAME,
			"version": LOCAL_PROTOCOL_VERSION,
			"order_id": self.order_id,
			"status": self.status.value,
			"error_code": self.error_code.value,
			"message": self.message,
		}


LocalResponseGenCertificate: TypeAlias = (
	LocalResponseProcessing | LocalResponseCertificateReady | LocalResponseError
)
LocalResponseFetchCertificate: TypeAlias = (
	LocalResponseProcessing | LocalResponseCertificateContentReady | LocalResponseError
)
LocalResponse: TypeAlias = LocalResponseGenCertificate | LocalResponseFetchCertificate


def _require_local_response_header(obj: dict[str, object]) -> None:
	if obj["protocol"] != LOCAL_PROTOCOL_NAME or obj["version"] != LOCAL_PROTOCOL_VERSION:
		raise LocalProtocolError("unsupported local response protocol or version")


def parse_local_response_object(value: object) -> LocalResponse:
	"""Parse one exact version-1 response received by a Delivery Service."""
	if not isinstance(value, dict):
		raise LocalProtocolError("local response must be a JSON object")
	status_value = _require_string(value.get("status"), "status")
	try:
		status = LocalResponseStatus(status_value)
	except ValueError as exc:
		raise LocalProtocolError("unsupported local response status") from exc

	common = {"protocol", "version", "order_id", "status"}
	if status is LocalResponseStatus.PROCESSING:
		obj = _require_exact_keys(value, frozenset(common))
		_require_local_response_header(obj)
		return LocalResponseProcessing(_require_order_id(obj["order_id"]))
	if status is LocalResponseStatus.READY:
		if "artifact_id" in value:
			obj = _require_exact_keys(value, frozenset({*common, "artifact_id", "fingerprint"}))
			_require_local_response_header(obj)
			return LocalResponseCertificateReady(
				_require_order_id(obj["order_id"]), _require_order_id(obj["artifact_id"]),
				_require_string(obj["fingerprint"], "fingerprint")
			)
		obj = _require_exact_keys(value, frozenset({*common, "certificate", "fingerprint"}))
		_require_local_response_header(obj)
		return LocalResponseCertificateContentReady(
			_require_order_id(obj["order_id"]), _require_string(obj["certificate"], "certificate"),
			_require_string(obj["fingerprint"], "fingerprint")
		)
	obj = _require_exact_keys(value, frozenset({*common, "error_code", "message"}))
	_require_local_response_header(obj)
	try:
		error_code = ErrorCode(_require_string(obj["error_code"], "error_code"))
	except ValueError as exc:
		raise LocalProtocolError("unsupported local error code") from exc
	message = _require_string(obj["message"], "message")
	if not message:
		raise LocalProtocolError("message must not be empty")
	return LocalResponseError(_require_order_id(obj["order_id"]), error_code, message)
