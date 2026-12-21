
class error_base(RuntimeError):
	pass

class error_bad_magic_string(error_base):
	pass

class error_bad_public_key(error_base):
	pass

class error_timestamp_out_of_bounds(error_base):
	pass

class error_nonce_already_used(error_base):
	pass

class error_request_too_long(error_base):
	pass

class error_signature_too_long(error_base):
	pass

class error_invalid_signature(error_base):
	pass

class error_expect_identifier(error_base):
	pass

class error_path_is_not_regular_file(error_base):
	def __init__(path: str):
		self._path = path
	def __str__(self) -> str:
		return f"{self._path} is not regular file."

class error_not_a_directory(error_base):
	def __init__(path: str):
		self._path = path
	def __str__(self) -> str:
		return f"{self._path} is not a directory."
