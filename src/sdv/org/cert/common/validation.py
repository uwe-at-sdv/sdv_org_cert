from __future__ import annotations

import re
from sdv.sec.util.exceptions import PublicKeyFormatError
from sdv.sec.util.sshkeys import PublicKeyInfo, parse_public_key
from ipaddress import ip_address
from .exceptions import (
	error_expect_bool_value,
	error_expect_int_value,
	error_expect_str_value,
	error_missing_section_in_config,
	error_missing_node_in_config,
	error_type_mismatch_in_config,
	error_expect_identifier,
	error_expect_hostname,
	error_bad_public_key,
	error_public_key_too_small,
	error_integer_out_of_bounds,
	)
from typing import Any, cast, Final, TypeAlias

#----- Constants ----------------------------------------------#
RE_IDENTIFIER_COMPILED: Final = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
RE_HOSTNAME_LABEL_COMPILED: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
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

def validate_hostname(obj: object) -> str:
	"""Accept a literal SSH HostName, without resolving or rewriting it.

	Allow ASCII DNS labels (including single-label names and a final root dot)
	and IPv4/IPv6 addresses. International names must use their ASCII/Punycode
	spelling. Brackets, IPv6 scope IDs and SSH expansions are deliberately not
	part of this configuration format; neither are ports or URLs.
	"""
	value = validate_string(obj)
	# ip_address also accepts scoped IPv6; '%' must be excluded explicitly
	# because it additionally introduces expansions in SSH configuration.
	if not value or not value.isascii() or '%' in value:
		raise error_expect_hostname(value)
	try:
		ip_address(value)
	except ValueError:
		pass
	else:
		return value
	name = value.removesuffix('.')
	labels = name.split('.')
	# Do not reinterpret a malformed dotted IPv4 address as a DNS name.
	if len(labels) == 4 and all(label.isdecimal() for label in labels):
		raise error_expect_hostname(value)
	if len(name) > 253 or any(
		RE_HOSTNAME_LABEL_COMPILED.fullmatch(label) is None
		for label in labels
	):
		raise error_expect_hostname(value)
	return value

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

# Encapsulate require-functions for better readability.
class accessor:
	def __init__(self, path_to_config: str):
		self._path = path_to_config
	def require_section(self, data: dict[str,Any], section: str) -> Any:
		return require_section_in_config(self._path,data,section)
	def require_bool(self, data: dict[str,Any], node: str) -> bool:
		return require_bool_in_config(self._path,data,node)
	def require_int(self, data: dict[str,Any], node: str) -> int:
		return require_int_in_config(self._path,data,node)
	def require_str(self, data: dict[str,Any], node: str) -> str:
		return require_str_in_config(self._path,data,node)
	def require_list_of_str(self, data: dict[str,Any], node: str) -> list[str]:
		return require_list_of_str_in_config(self._path,data,node)
	def require_dict(self, data: dict[str,Any], node: str) -> dict[Any, Any]:
		return require_dict_in_config(self._path,data,node)
	def require_int_in_range(self, data: dict[str,Any], node: str, a: int,b: int) -> int:
		v = self.require_int(data, node)
		if not a <= v <= b:
			raise error_integer_out_of_bounds(node,a,b)
		return v

def _parse_key(record: str) -> PublicKeyInfo:
	try:
		return parse_public_key(record)
	except PublicKeyFormatError as exc:
		raise error_bad_public_key() from exc


def get_rsa_key_bits(base64_blob: str) -> int:
	# This entry point accepts just the blob, without a trailing comment.
	if not base64_blob or any(c.isspace() for c in base64_blob):
		raise error_bad_public_key()
	bits: int | None = _parse_key('ssh-rsa ' + base64_blob).rsa_bits
	if bits is None:
		raise error_bad_public_key()
	return bits


def checked_public_key(public_key: str) -> PublicKeyInfo:
	"""Parse one OpenSSH record and apply the certificate service's key policy."""
	info = _parse_key(validate_string(public_key))
	if info.key_type not in ALLOWED_KEY_TYPES:
		raise error_bad_public_key()
	if info.rsa_bits is not None and info.rsa_bits < 2048:
		raise error_public_key_too_small()
	return info


def validate_public_key(public_key: str) -> None:
	checked_public_key(public_key)
