from __future__ import annotations

# Later: this module is part of sdv.sec.util

import os, stat
from sdv.org.cert.common.exceptions import (
# Later: exception from sdv.sec.util.exceptions
	error_path_is_not_regular_file,
	)

def ensure_regular_files(paths: tuple[str, ...]) -> None:
	"""Check only files needed by the caller; this is not full S4 validation."""
	flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
	for path in paths:
		fd = os.open(path, flags)
		try:
			if not stat.S_ISREG(os.fstat(fd).st_mode):
				raise error_path_is_not_regular_file(path)
		finally:
			os.close(fd)

