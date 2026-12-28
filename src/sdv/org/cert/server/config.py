from __future__ import annotations

from sdv.org.cert.common.file_access import open_input

import tomllib
from pathlib import Path
from dataclasses import dataclass
from sdv.org.cert.common.validation import (
	accessor, validate_identifier
	)

def check_inputs(paths: tuple[str, ...]) -> None:
	for path in paths:
		with open_input(path):
			pass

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
		a = accessor(path_to_toml)
		with open_input(path_to_toml) as fin:
			data = tomllib.load(fin)

			section_general = a.require_section(data,"general")
			debug = section_general["debug"]

			section_paths = a.require_section(data,"paths")
			path_to_ssh_keygen = a.require_str(section_paths,"path_to_ssh_keygen")
			path_to_ssh_ca = a.require_str(section_paths,"path_to_ssh_ca")
			path_to_allowed_signers = a.require_str(section_paths,"path_to_allowed_signers")
			path_to_server_certificate_chain = a.require_str(section_paths,"path_to_server_certificate_chain")
			path_to_server_private_key = a.require_str(section_paths,"path_to_server_private_key")
			path_to_nonce_cache = a.require_str(section_paths,"path_to_nonce_cache")
			if not Path(path_to_nonce_cache).is_absolute():
				raise ValueError("path_to_nonce_cache must be absolute")
			path_to_profiles = a.require_str(section_paths,"path_to_profiles")

			section_network = a.require_section(data,"network")
			host = a.require_str(section_network,"host")
# Allow 0 for automatic port selection.
			port = a.require_int_in_range(section_network,"port",0,65535)
			max_length_of_request = a.require_int(section_network,"max_length_of_request")
			max_clock_skew_sec = a.require_int(section_network,"max_clock_skew_sec")

			section_cert = a.require_section(data,"cert")
			namespace = a.require_str(section_cert,"namespace")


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
		check_inputs((
			self.path_to_ssh_keygen,
			self.path_to_allowed_signers, self.path_to_server_certificate_chain,
			self.path_to_profiles,
		))

		for path in (self.path_to_ssh_ca, self.path_to_server_private_key):
			with open_input(path, private=True):
				pass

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
		s += '\n'
		return s

@dataclass(frozen=True)
class provisioning_config:
	"""Read the same TOML file without requiring the signer's private files."""
	path_to_trusted_ca_certificate: str
	path_to_profiles: str
	path_to_hosts: str
	path_to_client_instructions: str | None
	cert_service_hostname: str
	port: int
	admin_name: str
	admin_email: str
	namespace: str
	path_to_provisioning_script: str | None = None
	path_to_ssh_ca_public_key: str | None = None
	cert_service_hostalias: str | None = None
	path_to_client_instructions_keygen: str | None = None

	@classmethod
	def from_toml(cls, path_to_toml: str) -> "provisioning_config":
		a = accessor(path_to_toml)
		with open_input(path_to_toml) as stream:
			data = tomllib.load(stream)
		paths = a.require_section(data, "paths")
		network = a.require_section(data, "network")
		provisioning = a.require_section(data, "provisioning")
		cert = a.require_section(data, "cert")
		path_to_ssh_ca_public_key = None
		if "path_to_ssh_ca_public_key" in paths:
			path_to_ssh_ca_public_key = a.require_str(paths, "path_to_ssh_ca_public_key")
		elif "path_to_ssh_ca" in paths:
			path_to_ssh_ca_public_key = a.require_str(paths, "path_to_ssh_ca") + ".pub"
		output = None
		if "path_to_provisioning_script" in provisioning:
			output = a.require_str(provisioning, "path_to_provisioning_script")
			if not Path(output).is_absolute():
				raise ValueError("provisioning.path_to_provisioning_script must be an absolute path")
		return cls(
			path_to_trusted_ca_certificate=a.require_str(paths, "path_to_trusted_ca_certificate"),
			path_to_profiles=a.require_str(paths, "path_to_profiles"),
			path_to_hosts=a.require_str(paths, "path_to_hosts"),
			path_to_client_instructions=(a.require_str(paths, "path_to_client_instructions")
				if "path_to_client_instructions" in paths else None),
			path_to_client_instructions_keygen=(a.require_str(paths, "path_to_client_instructions_keygen")
				if "path_to_client_instructions_keygen" in paths else None),
			cert_service_hostname=a.require_str(network, "cert_service_hostname"),
			cert_service_hostalias=(validate_identifier(network["cert_service_hostalias"])
				if "cert_service_hostalias" in network else None),
			port=a.require_int_in_range(network, "port",1,65535),
			admin_name=a.require_str(provisioning, "admin_name"),
			admin_email=a.require_str(provisioning, "admin_email"),
			namespace=a.require_str(cert, "namespace"),
			path_to_provisioning_script=output,
			path_to_ssh_ca_public_key=path_to_ssh_ca_public_key,
		)

	def ensure_paths(self) -> None:
		check_inputs((self.path_to_trusted_ca_certificate, self.path_to_profiles,
			self.path_to_hosts))
		if self.path_to_ssh_ca_public_key is not None:
			check_inputs((self.path_to_ssh_ca_public_key,))
		if self.path_to_client_instructions is not None:
			check_inputs((self.path_to_client_instructions,))
		if self.path_to_client_instructions_keygen is not None:
			check_inputs((self.path_to_client_instructions_keygen,))


DEFAULT_CONFIG_PATH = "/etc/sdv/org/cert/config.toml"

the_config: config | None = None

def load_config(path: str = DEFAULT_CONFIG_PATH) -> None:
	global the_config
	the_config = config.from_toml(path)

def get_config() -> config:
# load_config is called early in executables; so we can assert this.
	assert the_config is not None
	return the_config
