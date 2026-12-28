"""Small primitives for reading root-owned local service configuration."""

from __future__ import annotations

import os
import stat
from pathlib import Path


class TrustedFileError(ValueError):
	"""A file intended as trusted local configuration has unsafe metadata."""


def _open_trusted_regular_file(
	path: Path,
	*,
	expected_uid: int,
	expected_gid: int,
	private: bool,
) -> int:
	flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
	fd = os.open(path, flags)
	try:
		file_stat = os.fstat(fd)
		if not stat.S_ISREG(file_stat.st_mode):
			raise TrustedFileError(f"{path} is not a regular file")
		if file_stat.st_nlink != 1:
			raise TrustedFileError(f"{path} must not have hard links")
		if file_stat.st_uid != expected_uid or file_stat.st_gid != expected_gid:
			raise TrustedFileError(
				f"{path} must be owned by {expected_uid}:{expected_gid}"
			)
		permissions = stat.S_IMODE(file_stat.st_mode)
		if not permissions & stat.S_IRUSR:
			raise TrustedFileError(f"{path} is not readable by its owner")
		if permissions & (stat.S_IWGRP | stat.S_IWOTH):
			raise TrustedFileError(f"{path} must not be writable by group or other")
		if private and permissions & 0o077:
			raise TrustedFileError(f"{path} must not be accessible by group or other")
		return fd
	except BaseException:
		os.close(fd)
		raise


def validate_trusted_private_file(
	path: Path,
	*,
	expected_uid: int = 0,
	expected_gid: int = 0,
) -> None:
	"""Require a root-owned private regular file without following its path."""
	fd = _open_trusted_regular_file(
		path,
		expected_uid=expected_uid,
		expected_gid=expected_gid,
		private=True,
	)
	os.close(fd)


def read_trusted_text(
	path: Path,
	*,
	expected_uid: int = 0,
	expected_gid: int = 0,
) -> str:
	"""Read one regular, non-symlink trusted text file without a path race."""
	fd = _open_trusted_regular_file(
		path,
		expected_uid=expected_uid,
		expected_gid=expected_gid,
		private=False,
	)
	try:
		os.set_blocking(fd, True)
		with os.fdopen(fd, "r", encoding="utf-8") as trusted_file:
			fd = -1
			return trusted_file.read()
	finally:
		if fd >= 0:
			os.close(fd)
