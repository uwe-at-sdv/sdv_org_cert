from __future__ import annotations

import json, struct, time, secrets
from dataclasses import dataclass
from enum import StrEnum
from jsonschema import Draft202012Validator
from .exceptions import (
	error_version_not_supported,
	)
from .validation import (
	validate_string,
	validate_int,
	validate_identifier,
	validate_public_key,
	)
from typing import Any, TypeAlias

#----- Types --------------------------------------------------#
JSON: TypeAlias = dict[str, object]
class status(StrEnum):
	OK = "OK"
	ERROR = "ERROR"

#----- Helper -------------------------------------------------#
def build_sdv_cert_id(req: request_gen_certificate) -> str:
	return req.account + "_" + req.target_host

def bytes_to_hex(b: bytes) -> str:
	return ''.join([hex(int(c)).replace("x","0")[-2:] for c in b])

def decode_json(data: bytes) -> Any:
	"""Protocol JSON has unique object keys and integer numbers only."""
	def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
		result: dict[str, Any] = {}
		for key, value in pairs:
			if key in result:
				raise ValueError(f"Duplicate JSON field: {key}")
			result[key] = value
		return result

	def reject_number(value: str) -> Any:
		raise ValueError("Protocol JSON requires finite integer numbers")

	return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
		parse_constant=reject_number, parse_float=reject_number)


# Signature bytes and the complete frame have separate hard ceilings.
# max_length_of_request remains the configurable payload limit.
MAX_SIGNATURE_LENGTH = 8192
MAX_REQUEST_FRAME_LENGTH = 65536


#----- JSON Schema --------------------------------------------#
# Payload schemas only; the binary header carries the protocol version.
# Key structure, RSA size and profile authorization still need separate checks.
schema_request_gen_certificate_1: dict[Any, Any] = {
	"$schema": "https://json-schema.org/draft/2020-12/schema",
	"title": "request_gen_certificate (major version 1)",
	"type": "object",
	"additionalProperties": False,
	"required": ["account", "target_host", "profile", "public_key", "principal", "validity_sec"],
	"$defs": {
		"identifier": {
			"type": "string",
			"minLength": 1,
			"maxLength": 64,
# Unlike '$', this end assertion also rejects a final newline.
			"pattern": r"^[A-Za-z][A-Za-z0-9_-]{0,63}(?![\s\S])",
		},
	},
	"properties": {
		"account": {"$ref": "#/$defs/identifier", "description": "Authenticated identity in allowed_signers."},
		"target_host": {"$ref": "#/$defs/identifier", "description": "Requested destination; does not bind the certificate to this host."},
		"profile": {"$ref": "#/$defs/identifier"},
		"public_key": {
			"type": "string",
			"minLength": 1,
			"description": "OpenSSH public key; key format and size are validated separately. A trailing newline is permitted.",
		},
		"principal": {"$ref": "#/$defs/identifier", "description": "Requested certificate role, authorized by the profile."},
		"validity_sec": {"type": "integer", "minimum": 10, "maximum": 365 * 24 * 60 * 60},
	},
}
schema_response_certificate_1: dict[Any, Any] = {
	"$schema": "https://json-schema.org/draft/2020-12/schema",
	"title": "response_certificate (major version 1)",
	"type": "object",
	"additionalProperties": False,
	"required": ["certificate", "status", "details"],
	"properties": {
		"certificate": {"type": "string"},
		"status": {"type": "string", "enum": ["OK", "ERROR"]},
		"details": {"type": "string"},
	},
# A successful response contains a certificate and no error details.
# An error response must never contain a certificate.
	"oneOf": [
		{"properties": {"status": {"const": "OK"}, "certificate": {"minLength": 1}, "details": {"const": ""}}},
		{"properties": {"status": {"const": "ERROR"}, "certificate": {"const": ""}}},
	],
}

schema_request_gen_certificate_by_major_version = {
	"1": schema_request_gen_certificate_1
	}
schema_response_certificate_by_major_version = {
	"1": schema_response_certificate_1
	}

#----- Protocol classes ---------------------------------------#

@dataclass(frozen=True)
class binary_header:
	magic: str
# Version bit fields; the complete header is serialized little-endian.
# 0x01023456 means major version 0x1, minor version 0x2, patch 0x3456.
# Switch major version if a request or response class becomes incompatible.
	version: int
	length: int
	timestamp: int
	nonce: bytes
# Signature length. 0 means no signature data are transmitted
# (e.g. for responses). In case of a signature, the transmitted
# data are: header, payload, signature.
	sig_length: int

	FORMAT = "<8sIIQ16sI"
	SIZE = struct.calcsize(FORMAT)
	NONCE_SIZE = 16

	def get_version_triple(self) -> tuple[int,int,int]:
		return (self.version >> 24) & 0xff, (self.version >> 16) & 0xff, self.version & 0xffff

	@classmethod
	def create(cls, magic: str, version: int, length: int,sig_length: int) -> "binary_header":
		return cls(
			magic=magic,
			version=version,
			length=length,
			timestamp=int(time.time()),
			nonce=secrets.token_bytes(cls.NONCE_SIZE),
			sig_length=sig_length)

	def to_bytes(self) -> bytes:
		return struct.pack(self.FORMAT, self.magic.encode("utf-8"), self.version, self.length, self.timestamp, self.nonce, self.sig_length)
	@classmethod
	def from_bytes(cls,b: bytes) -> binary_header:
		m,v,l,ts,n,sl = struct.unpack(cls.FORMAT,b)
		return cls(m.rstrip(b"\x00").decode("utf-8"),v,l,ts,n,sl)
	def __str__(self) -> str:
		return f"binary_header [{self.magic},{hex(self.version)},{self.length},{self.timestamp},{bytes_to_hex(self.nonce)},{self.sig_length}]"

class payload_base:
	def to_json_object(self) -> JSON:
		raise NotImplementedError("to_json_object")

	@classmethod
	def from_json_object(cls, obj: JSON) -> "payload_base":
		raise NotImplementedError("from_json_object")

	def to_bytes(self) -> bytes:
		return json.dumps(self.to_json_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

	@classmethod
	def from_bytes(cls,b: bytes) -> "payload_base":
		return cls.from_json_object(decode_json(b))


@dataclass(frozen=True)
class request_gen_certificate(payload_base):
# Account is also the authenticated identity in allowed_signers (-Y verify -I).
	account: str
# The host (id) the certificate is created for, like e.g. neoguul.
# We deliberately restrict this to the format of an identifier.
	target_host: str
	profile: str
# The user's key to be signed.
	public_key: str
	principal: str
	validity_sec: int

	@staticmethod
	def _validate_schema(obj: object, version: int) -> None:
		major, minor, patch = (version >> 24) & 0xff, (version >> 16) & 0xff, version & 0xffff
		schema = schema_request_gen_certificate_by_major_version.get(str(major))
		if schema is None:
			raise error_version_not_supported(major, minor, patch)
		Draft202012Validator(schema).validate(obj)

	@classmethod
	def from_bytes(cls, b: bytes, version: int = 0x01000000) -> request_gen_certificate:
# Validate the original payload before field selection discards unknown fields.
# Network callers must pass the version from their received binary header.
		obj = decode_json(b)
		cls._validate_schema(obj, version)
		return cls.from_json_object(obj)

	def to_json_object(self) -> JSON:
		return {
			"account": self.account,
			"target_host": self.target_host,
			"profile": self.profile,
			"public_key": self.public_key,
			"principal": self.principal,
			"validity_sec": self.validity_sec,
			}

	@classmethod
	def from_json_object(cls, obj: JSON) -> request_gen_certificate:
		return cls(
			account=validate_identifier(obj["account"]),
			target_host=validate_identifier(obj["target_host"]),
			profile=validate_identifier(obj["profile"]),
			public_key=validate_string(obj["public_key"]),
			principal=validate_identifier(obj["principal"]),
			validity_sec=validate_int(obj["validity_sec"]),
			)

	def validate(self) -> None:
		"""Check public-key constraints after schema validation in from_bytes()."""

		validate_public_key(self.public_key)

@dataclass(frozen=True)
class response_certificate(payload_base):
# Empty on error, cert otherwise
	certificate: str
# "ok" or some short standardized error id.
	status: str
# empty if ok, prose describing the problem otherwise.
	details: str

	def to_json_object(self) -> JSON:
		return {
			"certificate": self.certificate,
			"status": self.status,
			"details": self.details
			}

	@classmethod
	def from_json_object(cls, obj: JSON) -> response_certificate:
		return cls(
			certificate=validate_string(obj["certificate"]),
			status=validate_identifier(obj["status"]),
			details=validate_string(obj["details"]),
			)

