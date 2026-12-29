"""Ownership policy used by the certificate tools on local Linux filesystems."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat
from typing import BinaryIO, Iterator

from sdv.sec.util.exceptions import (
	FilePolicyError,
	FilePublishedError
	)
from sdv.sec.util.files import (
	DirectoryPolicy,
	FilePolicy,
	CheckedDirectory,
	open_directory_checked,
	write_atomic
	)


@contextmanager
def checked_directory(path: Path) -> Iterator[CheckedDirectory]:
	"""Trust root-owned ancestors and the effective user's protected directories."""
	path = path.absolute()
	if '..' in path.parts:
		raise ValueError(f'Unexpected parent component: {path}')
# directory policy
	user = DirectoryPolicy(
		os.geteuid(),
		os.getegid(),
		)
	with ExitStack() as stack:
		parts = path.parts[1:]
		if path.is_relative_to('/tmp') and path != Path('/tmp'):
# Only trust a pinned sticky root-owned /tmp as anchor for a
# protected child. Never publish directly into the shared directory.
			fd = os.open('/tmp', os.O_DIRECTORY | os.O_NOFOLLOW)
			stack.callback(os.close, fd)
			info = os.fstat(fd)
			if info.st_uid != 0 or not info.st_mode & stat.S_ISVTX:
				raise PermissionError('Expected a root-owned sticky /tmp')
			try:
				child = open_directory_checked(parts[1], user, dir_fd=fd)
			except FilePolicyError as exc:
				raise PermissionError(f'/tmp/{parts[1]}: {exc}') from exc
			directory = stack.enter_context(child)
			parts = parts[2:]
		else:
			directory = stack.enter_context(open_directory_checked('/'))
		for part in parts:
			try:
				child = directory.open_directory(part)
			except FilePolicyError:
				try:
					child = directory.open_directory(part, user)
				except FilePolicyError as exc:
					raise PermissionError(f'{path}: directory component {part!r}: {exc}') from exc
			directory = stack.enter_context(child)
		yield directory


def open_input(path: str | Path, *, private: bool = False) -> BinaryIO:
	target = Path(path)
	with checked_directory(target.parent) as directory:
		try:
			stream: BinaryIO = directory.open_checked(target.name, FilePolicy(0, 0, not private, not private))
		except FilePolicyError:
			try:
				stream = directory.open_checked(target.name, FilePolicy(
					os.geteuid(), os.getegid(), not private, not private))
			except FilePolicyError as exc:
				raise PermissionError(f'{target}: {exc}') from exc
		return stream


def publish(
	path: Path,
	data: bytes,
	*,
	mode: int = 0o600,
	replace: bool = False,
	allow_sticky_tmp: bool = False,
) -> None:
	try:
		if allow_sticky_tmp and path.parent.absolute() == Path('/tmp'):
			# Public generated files may be placed directly in /tmp. The sticky
			# bit protects other users' entries; write_atomic still uses a random
			# temporary name, no-follow directory descriptor and atomic publish.
			fd = os.open('/tmp', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
			try:
				info = os.fstat(fd)
				if info.st_uid != 0 or not info.st_mode & stat.S_ISVTX:
					raise PermissionError('Expected a root-owned sticky /tmp')
				with CheckedDirectory(fd) as directory:
					fd = -1
					write_atomic(directory, path.name, data, mode=mode, replace=replace)
			finally:
				if fd >= 0:
					os.close(fd)
		else:
			with checked_directory(path.parent) as directory:
				write_atomic(directory, path.name, data, mode=mode, replace=replace)
	except FilePublishedError as exc:
		raise OSError(f'{path} was published, but cleanup or directory sync failed') from exc
