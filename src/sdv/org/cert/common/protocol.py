from __future__ import annotations

import json, struct, time, secrets, base64, binascii
from dataclasses import dataclass
from enum import StrEnum
from .exceptions import (
	error_expect_identifier,
	error_integer_out_of_bounds,
	error_public_key_too_small,
	error_bad_public_key
	)
from .validation import (
	ALLOWED_KEY_TYPES,
	validate_string,
	validate_int,
	validate_identifier,
	get_rsa_key_bits,
	)
from typing import TypeAlias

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
	def to_json_object(self) -> JSON:
		raise NotImplementedError("to_json_object")

	@classmethod
	def from_json_object(cls, obj: JSON) -> "payload_base":
		raise NotImplementedError("from_json_object")

	def to_bytes(self) -> bytes:
		return json.dumps(self.to_json_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

	@classmethod
	def from_bytes(cls,b: bytes) -> "payload_base":
		return cls.from_json_object(json.loads(b.decode("utf-8")))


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
		validate_identifier(self.account)
		validate_identifier(self.target_host)
		validate_identifier(self.profile)
		validate_string(self.public_key)

		clean_pubkey = self.public_key.strip()
		if "\n" in clean_pubkey or "\r" in clean_pubkey:
			raise error_bad_public_key()

		parts = clean_pubkey.split(maxsplit=2)
		if len(parts) < 2 or parts[0] not in ALLOWED_KEY_TYPES:
			raise error_bad_public_key()

# Refuse unsecure small keys
		if parts[0] == "ssh-rsa":
			if get_rsa_key_bits(parts[1]) < 2048:
				raise error_public_key_too_small()
		else:
			try:
				base64.b64decode(parts[1], validate=True)
			except binascii.Error:
				raise error_bad_public_key()

		validate_identifier(self.principal)
		validate_int(self.validity_sec)
# 366 days are allowed in theory.
		MAX_VALIDITY_SEC = 365 * 24 * 60 * 60
		if not 10 <= self.validity_sec <= MAX_VALIDITY_SEC:
			raise error_integer_out_of_bounds("validity_sec",10,MAX_VALIDITY_SEC)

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

