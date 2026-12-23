from __future__ import annotations

import os, stat, tomllib
from pathlib import Path
from dataclasses import dataclass
from sdv.org.cert.common.validation import (
	require_section_in_config,
	)
from sdv.org.cert.common.exceptions import (
	error_path_is_not_regular_file,
	error_not_a_directory,
	)

@dataclass(frozen=True)
class config:
	path_to_root_certificate: str
	path_to_sign_key: str
# Certificates from server go here
	dir_public_keys: str

	@staticmethod
	def expand(path: str) -> str:
		return str(Path(path).expanduser())

	@classmethod
	def from_toml(cls,path_to_toml: str) -> "config":
		with open(path_to_toml,"rb") as fin:
			data = tomllib.load(fin)

			section_paths =  require_section_in_config(path_to_toml,data,"paths")
			path_to_root_certificate = cls.expand(section_paths["path_to_root_certificate"])
			path_to_sign_key = cls.expand(section_paths["path_to_sign_key"])
			dir_public_keys = cls.expand(section_paths["dir_public_keys"])
			return cls(
				path_to_root_certificate,
				path_to_sign_key,
				dir_public_keys,
				)

	def ensure_paths(self) -> None:
# Open paths read only, don't follow symlinks.
		flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
		for p in (
			self.path_to_root_certificate,
			self.path_to_sign_key,
			):
			fd = os.open(p, flags)
			file_stat = os.fstat(fd)
			os.close(fd)
# Regular file?
			if not stat.S_ISREG(file_stat.st_mode):
				raise error_path_is_not_regular_file(p)
		for p in (
			self.dir_public_keys,
			):
			fd = os.open(p, flags)
			file_stat = os.fstat(fd)
			os.close(fd)
# Directory?
			if not stat.S_ISDIR(file_stat.st_mode):
				raise error_not_a_directory(p)

	def __str__(self) -> str:
		s = ''
		s += '[paths]\n'
		s += f'path_to_root_certificate = "{self.path_to_root_certificate}"\n'
		s += f'path_to_sign_key = "{self.path_to_sign_key}"\n'
		s += f'dir_public_keys = "{self.dir_public_keys}"\n'
		return s


the_client_config: config | None = None

def load_client_config() -> None:
	global the_client_config
	the_client_config = config.from_toml(str(Path("~/.sdv_org_cert/config.toml").expanduser()))

def get_client_config() -> config:
# load_client_config is called early in executables; so we can assert this.
	assert the_client_config is not None
	return the_client_config

