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
	if not isinstance(value, int):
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
	if not isinstance(data[node],int):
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

# From Gemini. We demand a minimum length for rsa keys.
def get_rsa_key_bits(base64_blob: str) -> int:
	try:
		raw = base64.b64decode(base64_blob, validate=True)
		offset = 0

# 1. Skip key-type
		(key_type_len,) = struct.unpack_from(">I", raw, offset)
		offset += 4 + key_type_len

# 2. Skip exponent e
		(exp_len,) = struct.unpack_from(">I", raw, offset)
		offset += 4 + exp_len

# 3. Read modulus n
		(mod_len,) = struct.unpack_from(">I", raw, offset)
		offset += 4
		modulus = raw[offset : offset + mod_len]
		if len(modulus) != mod_len:
			raise error_bad_public_key()

		modulus = modulus.lstrip(b"\x00")
		return len(modulus) * 8
	except (binascii.Error, struct.error):
		raise error_bad_public_key()
