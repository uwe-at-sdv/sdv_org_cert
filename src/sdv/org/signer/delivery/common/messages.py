"""Public Delivery protocol messages, suitable for both client and server packages.

This module deliberately has no dependency on SQLite, Unix sockets, signer
internals or ``ssh-keygen``.  Its canonical unsigned JSON bytes are the input
to the SSHSIG operation performed by a later client or server adapter.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final


PROTOCOL_NAME: Final = "sdv-delivery"
PROTOCOL_VERSION: Final = "1.0.0"
_IDENTIFIER_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_OPAQUE_ID_RE: Final = re.compile(r"[A-Za-z0-9_-]{16,256}\Z")


class ProtocolError(ValueError):
	"""A decoded value does not represent one exact public Delivery message."""


def _exact_object(value: object, required: frozenset[str]) -> dict[str, object]:
	if not isinstance(value, dict):
		raise ProtocolError("protocol message must be a JSON object")
	if frozenset(value) != required:
		raise ProtocolError(
			f"unexpected protocol fields; missing={sorted(required - value.keys())}, "
			f"unknown={sorted(value.keys() - required)}"
		)
	return value


def _string(value: object, field_name: str) -> str:
	if not isinstance(value, str) or not value:
		raise ProtocolError(f"{field_name} must be a non-empty string")
	return value


def _identifier(value: object, field_name: str) -> str:
	result = _string(value, field_name)
	if not _IDENTIFIER_RE.fullmatch(result):
		raise ProtocolError(f"{field_name} is not a valid identifier")
	return result


def _opaque_id(value: object, field_name: str) -> str:
	result = _string(value, field_name)
	if not _OPAQUE_ID_RE.fullmatch(result):
		raise ProtocolError(f"{field_name} is not a valid opaque identifier")
	return result


def _positive_int(value: object, field_name: str) -> int:
	if not isinstance(value, int) or isinstance(value, bool) or value < 1:
		raise ProtocolError(f"{field_name} must be a positive integer")
	return value


def _timestamp(value: object) -> int:
	if not isinstance(value, int) or isinstance(value, bool) or value < 0:
		raise ProtocolError("timestamp must be a non-negative integer")
	return value


def _check_header(obj: dict[str, object], operation: Operation) -> None:
	if obj["protocol"] != PROTOCOL_NAME or obj["version"] != PROTOCOL_VERSION:
		raise ProtocolError("unsupported protocol or version")
	if obj["operation"] != operation.value:
		raise ProtocolError("unexpected operation")


class Operation(StrEnum):
	"""Public operations defined by Delivery protocol version 1.0.0."""

	SUBMIT_SSH_CERTIFICATE = "submit_ssh_certificate"
	PICKUP_SSH_CERTIFICATE = "pickup_ssh_certificate"


class ResponseStatus(StrEnum):
	"""Public states returned for submit and pickup requests."""

	ACCEPTED = "accepted"
	PROCESSING = "processing"
	READY = "ready"
	ERROR = "error"


class ErrorCode(StrEnum):
	"""Stable public errors safe to return to a remote Delivery client."""

	INVALID_REQUEST = "INVALID_REQUEST"
	INVALID_SIGNATURE = "INVALID_SIGNATURE"
	REQUEST_EXPIRED = "REQUEST_EXPIRED"
	ORDER_ID_CONFLICT = "ORDER_ID_CONFLICT"
	ORDER_NOT_FOUND = "ORDER_NOT_FOUND"
	ORDER_NOT_READY = "ORDER_NOT_READY"
	SIGNING_FAILED = "SIGNING_FAILED"


@dataclass(frozen=True)
class _SignedRequestBase:
	"""Fields common to every signed public request."""

	request_id: str
	client_key_id: str
	timestamp: int
	signature: str

	def _unsigned_base(self, operation: Operation) -> dict[str, object]:
		return {
			"protocol": PROTOCOL_NAME,
			"version": PROTOCOL_VERSION,
			"operation": operation.value,
			"request_id": self.request_id,
			"client_key_id": self.client_key_id,
			"timestamp": self.timestamp,
		}

	def _canonical_unsigned_bytes(self, operation: Operation, extra: dict[str, object]) -> bytes:
		"""Return the deterministic JSON representation covered by SSHSIG."""
		return json.dumps(
			self._unsigned_base(operation) | extra,
			sort_keys=True,
			separators=(",", ":"),
			ensure_ascii=False,
		).encode("utf-8")


@dataclass(frozen=True)
class RequestSubmitSshCertificate(_SignedRequestBase):
	"""A signed request which asks Delivery to create one SSH certificate order."""

	account: str
	profile: str
	public_key: str
	principal: str
	validity_sec: int

	def unsigned_json_object(self) -> dict[str, object]:
		return self._unsigned_base(Operation.SUBMIT_SSH_CERTIFICATE) | {
			"account": self.account,
			"profile": self.profile,
			"public_key": self.public_key,
			"principal": self.principal,
			"validity_sec": self.validity_sec,
		}

	def canonical_unsigned_bytes(self) -> bytes:
		return self._canonical_unsigned_bytes(
			Operation.SUBMIT_SSH_CERTIFICATE,
			{
				"account": self.account,
				"profile": self.profile,
				"public_key": self.public_key,
				"principal": self.principal,
				"validity_sec": self.validity_sec,
			},
		)

	def to_json_object(self) -> dict[str, object]:
		return self.unsigned_json_object() | {"signature": self.signature}

	@classmethod
	def from_json_object(cls, value: object) -> RequestSubmitSshCertificate:
		obj = _exact_object(value, frozenset({
			"protocol", "version", "operation", "request_id", "client_key_id", "timestamp",
			"account", "profile", "public_key", "principal", "validity_sec", "signature",
		}))
		_check_header(obj, Operation.SUBMIT_SSH_CERTIFICATE)
		return cls(
			request_id=_opaque_id(obj["request_id"], "request_id"),
			client_key_id=_identifier(obj["client_key_id"], "client_key_id"),
			timestamp=_timestamp(obj["timestamp"]),
			signature=_string(obj["signature"], "signature"),
			account=_identifier(obj["account"], "account"),
			profile=_identifier(obj["profile"], "profile"),
			public_key=_string(obj["public_key"], "public_key"),
			principal=_identifier(obj["principal"], "principal"),
			validity_sec=_positive_int(obj["validity_sec"], "validity_sec"),
		)


@dataclass(frozen=True)
class RequestPickupSshCertificate(_SignedRequestBase):
	"""A signed request to retrieve or poll one previously accepted order."""

	order_id: str

	def unsigned_json_object(self) -> dict[str, object]:
		return self._unsigned_base(Operation.PICKUP_SSH_CERTIFICATE) | {"order_id": self.order_id}

	def canonical_unsigned_bytes(self) -> bytes:
		return self._canonical_unsigned_bytes(
			Operation.PICKUP_SSH_CERTIFICATE,
			{"order_id": self.order_id},
		)

	def to_json_object(self) -> dict[str, object]:
		return self.unsigned_json_object() | {"signature": self.signature}

	@classmethod
	def from_json_object(cls, value: object) -> RequestPickupSshCertificate:
		obj = _exact_object(value, frozenset({
			"protocol", "version", "operation", "request_id", "client_key_id", "timestamp",
			"order_id", "signature",
		}))
		_check_header(obj, Operation.PICKUP_SSH_CERTIFICATE)
		return cls(
			request_id=_opaque_id(obj["request_id"], "request_id"),
			client_key_id=_identifier(obj["client_key_id"], "client_key_id"),
			timestamp=_timestamp(obj["timestamp"]),
			signature=_string(obj["signature"], "signature"),
			order_id=_opaque_id(obj["order_id"], "order_id"),
		)


PublicRequest = RequestSubmitSshCertificate | RequestPickupSshCertificate


def request_from_json_object(value: object) -> PublicRequest:
	"""Parse one public submit or pickup request by its exact operation symbol."""
	if not isinstance(value, dict):
		raise ProtocolError("protocol message must be a JSON object")
	operation = value.get("operation")
	if operation == Operation.SUBMIT_SSH_CERTIFICATE.value:
		return RequestSubmitSshCertificate.from_json_object(value)
	if operation == Operation.PICKUP_SSH_CERTIFICATE.value:
		return RequestPickupSshCertificate.from_json_object(value)
	raise ProtocolError("unsupported operation")


@dataclass(frozen=True)
class ResponseSubmitAccepted:
	"""The server accepted a submit request and assigned its opaque order ID."""

	request_id: str
	order_id: str
	status: ResponseStatus = ResponseStatus.ACCEPTED

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": PROTOCOL_NAME,
			"version": PROTOCOL_VERSION,
			"operation": Operation.SUBMIT_SSH_CERTIFICATE.value,
			"request_id": self.request_id,
			"order_id": self.order_id,
			"status": self.status.value,
		}


@dataclass(frozen=True)
class ResponsePickupProcessing:
	"""The order is known but its certificate is not available yet."""

	request_id: str
	order_id: str
	status: ResponseStatus = ResponseStatus.PROCESSING

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": PROTOCOL_NAME,
			"version": PROTOCOL_VERSION,
			"operation": Operation.PICKUP_SSH_CERTIFICATE.value,
			"request_id": self.request_id,
			"order_id": self.order_id,
			"status": self.status.value,
		}


@dataclass(frozen=True)
class ResponsePickupReady:
	"""A ready order and its non-secret SSH certificate text."""

	request_id: str
	order_id: str
	certificate: str
	fingerprint: str
	status: ResponseStatus = ResponseStatus.READY

	def to_json_object(self) -> dict[str, object]:
		return {
			"protocol": PROTOCOL_NAME,
			"version": PROTOCOL_VERSION,
			"operation": Operation.PICKUP_SSH_CERTIFICATE.value,
			"request_id": self.request_id,
			"order_id": self.order_id,
			"status": self.status.value,
			"certificate": self.certificate,
			"fingerprint": self.fingerprint,
		}


@dataclass(frozen=True)
class ResponseError:
	"""A structured public error for either submit or pickup."""

	request_id: str
	operation: Operation
	error_code: ErrorCode
	message: str
	order_id: str | None = None
	status: ResponseStatus = ResponseStatus.ERROR

	def to_json_object(self) -> dict[str, object]:
		result: dict[str, object] = {
			"protocol": PROTOCOL_NAME,
			"version": PROTOCOL_VERSION,
			"operation": self.operation.value,
			"request_id": self.request_id,
			"status": self.status.value,
			"error_code": self.error_code.value,
			"message": self.message,
		}
		if self.order_id is not None:
			result["order_id"] = self.order_id
		return result
