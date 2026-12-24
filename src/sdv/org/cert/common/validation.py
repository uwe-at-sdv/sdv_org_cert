from __future__ import annotations

import re, struct, base64, binascii
from .exceptions import (
	error_expect_bool_value,
	error_expect_int_value,
	error_expect_str_value,
	error_missing_section_in_config,
	error_missing_node_in_config,
	error_type_mismatch_in_config,
	error_expect_identifier,
	error_bad_public_key,
	error_public_key_too_small,
	)
from typing import Any, cast, Final, TypeAlias

#----- Constants ----------------------------------------------#
RE_IDENTIFIER_COMPILED: Final = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
ALLOWED_KEY_TYPES: tuple[str, ...] = (
# Modern (Ed25519 + FIDO2/YubiKey)
	"ssh-ed25519",
	"sk-ssh-ed25519@openssh.com",
# ECDSA (NIST-Curves + FIDO2/YubiKey)
	"ecdsa-sha2-nistp256",
	"ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp521",
	"sk-ecdsa-sha2-nistp256@openssh.com",
# Old school but useful.
	"ssh-rsa",
	)

#----- Validation ---------------------------------------------#
def validate_bool(value: object) -> bool:
	if not isinstance(value, bool):
		raise error_expect_bool_value(value)
	return value

def validate_int(value: object) -> int:
	if type(value) is not int:
		raise error_expect_int_value(value)
	return value

def validate_string(value: object) -> str:
	if not isinstance(value, str):
		raise error_expect_str_value(value)
	return value

def validate_identifier(obj: Any) -> str:
	result = validate_string(obj)
	if not RE_IDENTIFIER_COMPILED.fullmatch(result):
		raise error_expect_identifier(result)
	return result

def require_section_in_config(path: str,data: dict[str,Any], section: str) -> Any:
	if not section in data:
		raise error_missing_section_in_config(path, section)
	return data[section]

def require_bool_in_config(path: str,data: dict[str,Any], node: str) -> bool:
	if not node in data:
		raise error_missing_node_in_config(path,node)
	if not isinstance(data[node],bool):
		raise error_type_mismatch_in_config(path,node,"bool",data[node])
	return cast(bool, data[node])

def require_int_in_config(path: str,data: dict[str,Any], node: str) -> int:
	if not node in data:
		raise error_missing_node_in_config(path,node)
	if type(data[node]) is not int:
		raise error_type_mismatch_in_config(path,node,"int",data[node])
	return cast(int, data[node])

def require_str_in_config(path: str,data: dict[str,Any], node: str) -> str:
	if not node in data:
		raise error_missing_node_in_config(path,node)
	if not isinstance(data[node],str):
		raise error_type_mismatch_in_config(path,node,"str",data[node])
	return cast(str, data[node])

def require_list_of_str_in_config(path: str,data: dict[str,Any], node: str) -> list[str]:
	if not node in data:
		raise error_missing_node_in_config(path,node)
	if not isinstance(data[node],list):
		raise error_type_mismatch_in_config(path,node,"list",data[node])
	for e in data[node]:
		if not isinstance(e,str):
			raise error_type_mismatch_in_config(path,node,"str",e)
	return cast(list[str], data[node])

def require_dict_in_config(path: str,data: dict[str,Any], node: str) -> dict[Any, Any]:
	if not node in data:
		raise error_missing_node_in_config(path,node)
	if not isinstance(data[node],dict):
		raise error_type_mismatch_in_config(path,node,"dict",data[node])
	return cast(dict[Any, Any], data[node])

# SSH string/mpint layout: RFC 4251/4253; security-key fields: OpenSSH PROTOCOL.u2f.
class _ssh_key_reader:
	"""Read bounded SSH wire-format strings; reject truncation and trailing data."""
	def __init__(self, raw: bytes):
		self.raw = raw
		self.offset = 0

	def string(self) -> bytes:
		if len(self.raw) - self.offset < 4:
			raise error_bad_public_key()
		size = struct.unpack_from(">I", self.raw, self.offset)[0]
		self.offset += 4
		if size > len(self.raw) - self.offset:
			raise error_bad_public_key()
		value = self.raw[self.offset:self.offset + size]
		self.offset += size
		return value

	def positive_mpint(self) -> int:
		value = self.string()
		# SSH mpints are signed, minimal, big-endian integers. Public RSA
		# components must be positive; a leading zero is only a sign guard.
		if not value or value[0] & 0x80:
			raise error_bad_public_key()
		if value[0] == 0 and (len(value) == 1 or not value[1] & 0x80):
			raise error_bad_public_key()
		return int.from_bytes(value, "big")

	def finish(self) -> None:
		if self.offset != len(self.raw):
			raise error_bad_public_key()


def _decode_key_blob(blob: str) -> bytes:
	try:
		return base64.b64decode(blob, validate=True)
	except (ValueError, binascii.Error):
		raise error_bad_public_key() from None


def get_rsa_key_bits(base64_blob: str) -> int:
	reader = _ssh_key_reader(_decode_key_blob(base64_blob))
	if reader.string() != b"ssh-rsa":
		raise error_bad_public_key()
	reader.positive_mpint()  # public exponent
	modulus = reader.positive_mpint()
	reader.finish()
	return modulus.bit_length()


def validate_public_key(public_key: str) -> None:
	"""Validate one plain SSH public key; OpenSSH checks key semantics before signing.

	No certificates or authorized_keys options are accepted. Comments and a final
	line ending are allowed. This is format validation, not a cryptographic test.
	"""
	clean = validate_string(public_key).strip(" \t\r\n")
	if any((ord(c) < 32 and c != "\t") or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in clean):
		raise error_bad_public_key()
	parts = clean.split(maxsplit=2)
	if len(parts) < 2 or parts[0] not in ALLOWED_KEY_TYPES:
		raise error_bad_public_key()
	key_type, blob = parts[:2]
	reader = _ssh_key_reader(_decode_key_blob(blob))
	if reader.string() != key_type.encode("ascii"):
		raise error_bad_public_key()
	if key_type == "ssh-rsa":
		if get_rsa_key_bits(blob) < 2048:
			raise error_public_key_too_small()
		return
	if key_type in {"ssh-ed25519", "sk-ssh-ed25519@openssh.com"}:
		if len(reader.string()) != 32:
			raise error_bad_public_key()
	else:
		curve = key_type.removeprefix("sk-").removeprefix("ecdsa-sha2-").removesuffix("@openssh.com")
		if reader.string() != curve.encode("ascii"):
			raise error_bad_public_key()
		point = reader.string()
		# OpenSSH uses uncompressed SEC1 points. On-curve validation stays
		# with ssh-keygen, rather than implementing elliptic-curve arithmetic.
		if len(point) != {"nistp256": 65, "nistp384": 97, "nistp521": 133}[curve] or point[0] != 4:
			raise error_bad_public_key()
	if key_type.startswith("sk-"):
		if not reader.string():  # FIDO application string
			raise error_bad_public_key()
	reader.finish()
