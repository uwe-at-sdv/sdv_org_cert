from __future__ import annotations

import re, json, struct, time, secrets
from dataclasses import dataclass
from .exceptions import (
	error_expect_identifier
	)
from typing import Any, Final, TypeAlias

#----- Constants ----------------------------------------------#
RE_IDENTIFIER_COMPILED: Final = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")

#----- Types --------------------------------------------------#
JSON: TypeAlias = dict[str, object]

#----- Helper -------------------------------------------------#
def build_sdv_cert_id(req: request_gen_certificate):
	return req.account + "_" + req.target_host

def bytes_to_hex(b: bytes) -> str:
	return ''.join([hex(int(c)).replace("x","0")[-2:] for c in b])

#----- Validation ---------------------------------------------#
def validate_string(value: object) -> str:
	assert isinstance(value, str)
	return value

def validate_int(value: object) -> int:
	assert isinstance(value, int)
	return value

def validate_identifier(obj: Any) -> str:
	result = validate_string(obj)
	if not RE_IDENTIFIER_COMPILED.fullmatch(result):
		raise error_expect_identifier()
	return result

#----- Protocol classes ---------------------------------------#

@dataclass(frozen=True)
class binary_header:
	magic: str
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

	@classmethod
	def create(cls, magic: str, version: int, length: int,sig_length: int) -> "binary_header":
		return cls(
			magic=magic,
			version=version,
			length=length,
			timestamp=int(time.time()),
			nonce=secrets.token_bytes(cls.SIZE),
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
	def to_bytes(self) -> bytes:
		return json.dumps(self.to_json_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

	@classmethod
	def from_bytes(cls,b: bytes):
		return cls.from_json_object(json.loads(b.decode("utf-8")))


@dataclass(frozen=True)
class request_gen_certificate(payload_base):
	account: str
# The host (id) the certificate is created for, like e.g. neoguul.
# We deliberately restrict this to the format of an identifier.
	target_host: str
	profile: str
# The user's key to be signed.
	public_key: str
	principal: str
	validity_sec: int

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

@dataclass(frozen=True)
class response_certificate(payload_base):
	certificate: str

	def to_json_object(self) -> JSON:
		return {
			"certificate": self.certificate
			}

	@classmethod
	def from_json_object(cls, obj: JSON) -> response_certificate:
		return cls(
			certificate=validate_string(obj["certificate"]),
			)

