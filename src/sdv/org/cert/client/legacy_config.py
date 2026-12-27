"""Unversioned configuration retained for the experimental cert_client.py only."""
from __future__ import annotations

import os, stat, tomllib
from pathlib import Path
from dataclasses import dataclass
from sdv.org.cert.common.validation import (
	accessor,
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
# Address of certifying host
	cert_service_hostname: str
	cert_service_port: int

	@staticmethod
	def expand(path: str) -> str:
		return str(Path(path).expanduser())

	@classmethod
	def from_toml(cls,path_to_toml: str) -> "config":
		a = accessor(path_to_toml)
		with open(path_to_toml,"rb") as fin:
			data = tomllib.load(fin)

			section_paths =  a.require_section(data,"paths")
			path_to_root_certificate = cls.expand(section_paths["path_to_root_certificate"])
			path_to_sign_key = cls.expand(section_paths["path_to_sign_key"])
			dir_public_keys = cls.expand(section_paths["dir_public_keys"])
			
			section_network =  a.require_section(data,"network")
			cert_service_hostname = a.require_str(section_network,"cert_service_hostname")
			cert_service_port = a.require_int_in_range(section_network,"cert_service_port",1,65535)

			return cls(
				path_to_root_certificate,
				path_to_sign_key,
				dir_public_keys,
				cert_service_hostname,
				cert_service_port,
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
		s += '\n'
		s += '[network]\n'
		s += f'cert_service_hostname = "{self.cert_service_hostname}"\n'
		s += f'cert_service_port = "{self.cert_service_port}"\n'
		return s


the_client_config: config | None = None

def load_client_config() -> None:
	global the_client_config
	the_client_config = config.from_toml(str(Path("~/.sdv_org_cert/config.toml").expanduser()))

def get_client_config() -> config:
# load_client_config is called early in executables; so we can assert this.
	assert the_client_config is not None
	return the_client_config

