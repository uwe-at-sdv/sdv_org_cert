from __future__ import annotations

import os, stat, tomllib
from pathlib import Path
from dataclasses import dataclass
from sdv.org.cert.common.validation import (
	require_bool_in_config,
	require_int_in_config,
	require_str_in_config,
	require_section_in_config,
	)
from sdv.org.cert.common.exceptions import (
	error_path_is_not_regular_file,
	)

@dataclass(frozen=True)
class config:
	debug: bool

	path_to_ssh_keygen: str
	path_to_ssh_ca: str
	path_to_allowed_signers: str
	path_to_server_certificate_chain: str
	path_to_server_private_key: str
	path_to_nonce_cache: str
	path_to_profiles: str

	host: str
	port: int
	max_length_of_request: int
	max_clock_skew_sec: int

	namespace: str

	@classmethod
	def from_toml(cls,path_to_toml: str) -> "config":
		with open(path_to_toml,"rb") as fin:
			data = tomllib.load(fin)

			section_general = require_section_in_config(path_to_toml,data,"general")
			debug = section_general["debug"]

			section_paths = require_section_in_config(path_to_toml,data,"paths")
			path_to_ssh_keygen = require_str_in_config(path_to_toml,section_paths,"path_to_ssh_keygen")
			path_to_ssh_ca = require_str_in_config(path_to_toml,section_paths,"path_to_ssh_ca")
			path_to_allowed_signers = require_str_in_config(path_to_toml,section_paths,"path_to_allowed_signers")
			path_to_server_certificate_chain = require_str_in_config(path_to_toml,section_paths,"path_to_server_certificate_chain")
			path_to_server_private_key = require_str_in_config(path_to_toml,section_paths,"path_to_server_private_key")
			path_to_nonce_cache = require_str_in_config(path_to_toml,section_paths,"path_to_nonce_cache")
			if not Path(path_to_nonce_cache).is_absolute():
				raise ValueError("path_to_nonce_cache must be absolute")
			path_to_profiles = require_str_in_config(path_to_toml,section_paths,"path_to_profiles")

			section_network = require_section_in_config(path_to_toml,data,"network")
			host = require_str_in_config(path_to_toml,section_network,"host")
			port = require_int_in_config(path_to_toml,section_network,"port")
			max_length_of_request = require_int_in_config(path_to_toml,section_network,"max_length_of_request")
			max_clock_skew_sec = require_int_in_config(path_to_toml,section_network,"max_clock_skew_sec")

			section_cert = require_section_in_config(path_to_toml,data,"cert")
			namespace = require_str_in_config(path_to_toml,section_cert,"namespace")

			return cls(
				debug,
				path_to_ssh_keygen,
				path_to_ssh_ca,
				path_to_allowed_signers,
				path_to_server_certificate_chain,
				path_to_server_private_key,
				path_to_nonce_cache,
				path_to_profiles,
				host,
				port,
				max_length_of_request,
				max_clock_skew_sec,
				namespace
				)

	def ensure_paths(self) -> None:
# Open paths read only, don't follow symlinks.
		flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
		for p in (
			self.path_to_ssh_keygen,
			self.path_to_ssh_ca,
			self.path_to_allowed_signers,
			self.path_to_server_certificate_chain,
			self.path_to_server_private_key,
			self.path_to_profiles,
			):
			fd = os.open(p, flags)
			file_stat = os.fstat(fd)
			os.close(fd)
# Regular file?
			if not stat.S_ISREG(file_stat.st_mode):
				raise error_path_is_not_regular_file(p)

	def __str__(self) -> str:
		s = ''
		s += '[general]\n'
		s += f'debug = "{self.debug}"\n'
		s += '\n'
		s += '[paths]\n'
		s += f'path_to_ssh_keygen = "{self.path_to_ssh_keygen}"\n'
		s += f'path_to_ssh_ca = "{self.path_to_ssh_ca}"\n'
		s += f'path_to_allowed_signers = "{self.path_to_allowed_signers}"\n'
		s += f'path_to_server_certificate_chain = "{self.path_to_server_certificate_chain}"\n'
		s += f'path_to_server_private_key = "{self.path_to_server_private_key}"\n'
		s += f'path_to_nonce_cache = "{self.path_to_nonce_cache}"\n'
		s += f'path_to_profiles = "{self.path_to_profiles}"\n'
		s += '\n'
		s += '[network]\n'
		s += f'host = "{self.host}"\n'
		s += f'port = {self.port}\n'
		s += f'max_length_of_request = {self.max_length_of_request}\n'
		s += f'max_clock_skew_sec = {self.max_clock_skew_sec}\n'
		s += '\n'
		s += '[cert]\n'
		s += f'namespace = "{self.namespace}"\n'
		return s

DEFAULT_CONFIG_PATH = "/etc/sdv/org/cert/config.toml"

the_config: config | None = None

def load_config(path: str = DEFAULT_CONFIG_PATH) -> None:
	global the_config
	the_config = config.from_toml(path)

def get_config() -> config:
# load_config is called early in executables; so we can assert this.
	assert the_config is not None
	return the_config
