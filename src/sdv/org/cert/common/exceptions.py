from __future__ import annotations
import time
from typing import Any, Tuple

class error_base(RuntimeError):
	pass

#----- Configuration ------------------------------------------#
class error_invalid_profile_config(error_base):
	def __init__(self, path: str, details: str):
		super().__init__(f"File {path}: {details}")

class error_missing_section_in_config(error_base):
	def __init__(self,path: str, missing: str):
		self._path = path
		self._missing = missing
	def __str__(self) -> str:
		return f"File {self._path}, missing section in config: {self._missing}"

class error_missing_node_in_config(error_base):
	def __init__(self,path: str, missing: str):
		self._path = path
		self._missing = missing
	def __str__(self) -> str:
		return f"File {self._path}, missing node in config: {self._missing}"

class error_unknown_node_in_config(error_base):
	def __init__(self, path: str, node: str):
		self._path = path
		self._node = node
	def __str__(self) -> str:
		return f"File {self._path}, unknown node in config: {self._node}"

class error_type_mismatch_in_config(error_base):
	def __init__(self,path: str, node: str, expected_type: str, got_value: Any):
		self._path = path
		self._node = node
		self._exp = expected_type
		self._got = got_value
	def __str__(self) -> str:
		return f"File {self._path}, node {self._node}: expected object of type {self._exp}, got {str(self._got)}"

class error_unknown_extension_in_config(error_base):
	def __init__(self,path: str, ext: str):
		self._path = path
		self._ext = ext
	def __str__(self) -> str:
		return f"File {self._path}, unkown extension in config: {self._ext}"

class error_expect_bool_value(error_base):
	def __init__(self,got: Any):
		self._got = got
	def __str__(self) -> str:
		got = str(self._got)[:32]
		cls = str(self._got.__class__)
		return f"Expected bool, got '{got}' of type {cls}."

class error_expect_int_value(error_base):
	def __init__(self,got: Any):
		self._got = got
	def __str__(self) -> str:
		got = str(self._got)[:32]
		cls = str(self._got.__class__)
		return f"Expected int, got '{got}' of type {cls}."

class error_expect_str_value(error_base):
	def __init__(self,got: Any):
		self._got = got
	def __str__(self) -> str:
		got = str(self._got)[:32]
		cls = str(self._got.__class__)
		return f"Expected str, got '{got}' of type {cls}."

class error_expect_identifier(error_base):
	def __init__(self,got: str):
		self._got = got
	def __str__(self) -> str:
		return f"Expected identifier, got '{self._got}'."

class error_expect_hostname(error_base):
	def __init__(self, got: str):
		super().__init__(f"Expected DNS hostname or IP address, got {got!r}.")

#----- Environment --------------------------------------------#
class error_path_is_not_regular_file(error_base):
	def __init__(self,path: str):
		self._path = path
	def __str__(self) -> str:
		return f"{self._path} is not regular file."

class error_not_a_directory(error_base):
	def __init__(self,path: str):
		self._path = path
	def __str__(self) -> str:
		return f"{self._path} is not a directory."

#----- Request validation -------------------------------------#
class error_unauthorized(error_base):
	def __init__(self, details: str):
		self._details = details
	def __str__(self) -> str:
		return f"Unauthorized {self._details}"
	
class error_no_such_profile(error_base):
	def __init__(self, prf: str):
		self._profile = prf
	def __str__(self) -> str:
		return f"No such profile: {self._profile}"
	
class error_integer_out_of_bounds(error_base):
	def __init__(self,name: str, a: int, b: int):
		self._name = name
		self._a = a
		self._b = b
	def __str__(self) -> str:
		return f"{self._name} out of bounds. Expect range {self._a} to {self._b}."

class error_timestamp_out_of_bounds(error_base):
	def __init__(self,max_clock_skew_sec: float, now: float):
		self._skew = max_clock_skew_sec
		self._now = now
	def __str__(self) -> str:
		return f"Timestamp out of bounds. Server has time {self._now} right now. Please check client time, maximimum allowed skew is {self._skew} seconds."

class error_bad_magic_string(error_base):
	def __init__(self,exp: Tuple[str], got: str):
		self._exp = exp
		self._got = got
	def __str__(self) -> str:
		return f"bad magic string; expected one of {{{' '.join(self._exp)}}}, got '{self._got}'."

class error_version_not_supported(error_base):
	def __init__(self,major: int, minor: int, patch: int):
		self._version = [major, minor, patch]
	def __str__(self) -> str:
		return f"Version {'.'.join(map(str,self._version))} not supported."

class error_bad_public_key(error_base):
	def __str__(self) -> str:
		return "Bad public key"

class error_public_key_too_small(error_base):
	def __str__(self) -> str:
		return "Public key too small"

class error_nonce_already_used(error_base):
	def __str__(self) -> str:
		return "Nonce already used"

class error_request_too_long(error_base):
	def __init__(self,exp: int, got: int):
		self._exp = exp
		self._got = got
	def __str__(self) -> str:
		return f"Request too long; expected {self._exp}, got {self._got}."

class error_signature_too_long(error_base):
	def __init__(self,exp: int, got: int):
		self._exp = exp
		self._got = got
	def __str__(self) -> str:
		return f"Signature too long; expected {self._exp}, got {self._got}."

class error_invalid_signature(error_base):
	def __init__(self,*details: str):
		self._details = details
	def __str__(self) -> str:
		return " ".join(self._details)

