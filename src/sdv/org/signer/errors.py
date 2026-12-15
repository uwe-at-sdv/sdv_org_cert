"""Local protocol error codes and signing backend errors."""

from enum import StrEnum


class ErrorCode(StrEnum):
	"""Machine-readable errors which are safe to return to a protocol caller."""

	INVALID_REQUEST = "INVALID_REQUEST"
	INVALID_SIGNATURE = "INVALID_SIGNATURE"
	UNAUTHORIZED_PEER = "UNAUTHORIZED_PEER"
	POLICY_DENIED = "POLICY_DENIED"
	INVALID_PUBLIC_KEY = "INVALID_PUBLIC_KEY"
	ORDER_ID_CONFLICT = "ORDER_ID_CONFLICT"
	ORDER_NOT_FOUND = "ORDER_NOT_FOUND"
	SIGNING_FAILED = "SIGNING_FAILED"


class SigningBackendError(Exception):
	"""The trusted signing backend could not create the requested artifact."""
