"""Versioned local client configuration, independent of server configuration.

Loading validates data and references, without opening keys/certificates or
contacting hosts. Host assignments describe connections, not certificate scope.
The legacy experimental client keeps its separate, unversioned configuration.
"""
from __future__ import annotations

import json
import os
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sdv.org.cert.common.exceptions import (
	error_base,
	error_unknown_node_in_config
	)
from sdv.org.cert.common.types import host_entry
from sdv.org.cert.common.validation import (
	accessor,
	validate_hostname,
	validate_identifier
	)

#----- Constants ----------------------------------------------#
DEFAULT_CONFIG_PATH = '~/.sdv_org_cert/config.toml'
FORMAT_VERSION = 1
MAX_VALIDITY_SEC = 365 * 24 * 60 * 60

comments: dict[str, str] = {
	"device":
		"The host where the certificate is stored on, e.g. your local hostname.",
	"default_principal":
		"In sdv-org-cert, an SSH certificate is created for a single principal."
		"\nIf the principal is not specified on the command line, this default is used.",
	"tls_server_name":
		"Optional. This is one of the names specified in the server certificate's"
		"\nSAN section in case cert_service_hostname is not mentioned in the SAN.",
	"path_to_private_key":
		"Our filename pattern for keys is\nid_<keytype>_<localuser>_<device>_<principal>[ | .pub | -cert.pub]."
		"\nMake sure the secret key (the one without suffix) never leaves the device."
	}

#----- Exceptions ---------------------------------------------#
class error_invalid_client_config(error_base):
	def __init__(self, path: str, details: str):
		super().__init__(f'File {path}: {details}')

#----- Helpers ------------------------------------------------#
def comment_to_str(key: str) -> str:
	if key not in comments:
		return ""
	return "\n".join(map(lambda line: "# " + line,comments[key].split("\n")))

#----- Validation ---------------------------------------------#
def _known(path: str, data: dict[str, Any], allowed: set[str], section: str = '') -> None:
	for key in data:
		if key not in allowed:
			raise error_unknown_node_in_config(path, f'{section}.{key}' if section else key)


def _text(path: str, value: str, field: str) -> str:
	if not value.strip() or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
		raise error_invalid_client_config(path, f'{field} must be nonempty text without control characters')
	return value


def normalize_file_path(path: str, value: str, field: str) -> str:
	_text(path, value, field)
	if value.startswith('~/'):
		value = str(Path(value).expanduser())
	if not Path(value).is_absolute():
		raise error_invalid_client_config(path, f'{field} must be absolute or start with ~/')
	# Normalize lexical aliases without consulting the filesystem or following
	# symlinks. Filesystem ownership and symlink checks belong to installation/use.
	normalized = os.path.normpath(value)
	if normalized == os.path.sep:
		raise error_invalid_client_config(path, f'{field} must name a file')
	return normalized


@dataclass(frozen=True)
class principal_config:
	profile: str
	path_to_private_key: str
	path_to_public_key: str
	path_to_certificate: str
	default_validity_sec: int
	max_validity_sec: int
	hosts: tuple[str, ...]


@dataclass(frozen=True)
class config:
	format_version: int
	account: str
	device: str
	default_principal: str
	path_to_root_certificate: str
	path_to_sign_key: str
	cert_service_hostname: str
	cert_service_port: int
	# TLS verification/SNI name for the client. Provisioning currently supplies
	# no separate TLS name; the loader defaults to cert_service_hostname.
	# An explicit override can be entered manually in the client configuration.
	tls_server_name: str
	namespace: str
	principals: dict[str, principal_config]
	hosts: dict[str, host_entry]

	@classmethod
	def from_toml(cls, path_to_toml: str = DEFAULT_CONFIG_PATH) -> config:
		path = Path(path_to_toml).expanduser()
		with path.open('rb') as stream:
			return cls.from_dict(tomllib.load(stream), source=str(path))

	@classmethod
	def from_dict(cls, data: dict[str, Any], *, source: str = '<client config>') -> config:
		"""Validate the same contract for TOML input and programmatic writers."""
		a = accessor(source)
		_known(source, data, {'format_version', 'identity', 'paths', 'network', 'cert', 'principals', 'hosts'})
		version = a.require_int(data, 'format_version')
		if version != FORMAT_VERSION:
			raise error_invalid_client_config(source, f'Unsupported format_version {version}; expected {FORMAT_VERSION}')
		identity = a.require_dict(data, 'identity')
		paths = a.require_dict(data, 'paths')
		network = a.require_dict(data, 'network')
		cert = a.require_dict(data, 'cert')
		_known(source, identity, {'account', 'device', 'default_principal'}, 'identity')
		_known(source, paths, {'path_to_root_certificate', 'path_to_sign_key'}, 'paths')
		_known(source, network, {'cert_service_hostname', 'cert_service_port', 'tls_server_name'}, 'network')
		_known(source, cert, {'namespace'}, 'cert')
		account = validate_identifier(a.require_str(identity, 'account'))
		device = validate_identifier(a.require_str(identity, 'device'))
		default_principal = validate_identifier(a.require_str(identity, 'default_principal'))
		root_ca = normalize_file_path(source, a.require_str(paths, 'path_to_root_certificate'), 'paths.path_to_root_certificate')
		sign_key = normalize_file_path(source, a.require_str(paths, 'path_to_sign_key'), 'paths.path_to_sign_key')
		hostname = validate_hostname(a.require_str(network, 'cert_service_hostname'))
		port = a.require_int_in_range(network, 'cert_service_port', 1, 65535)
		tls_name = validate_hostname(a.require_str(network, 'tls_server_name')) if 'tls_server_name' in network else hostname
		namespace = _text(source, a.require_str(cert, 'namespace'), 'cert.namespace')

		hosts: dict[str, host_entry] = {}
		for name, value in a.require_dict(data, 'hosts').items():
			validate_identifier(name)
			node = a.require_dict({name: value}, name)
			_known(source, node, {'hostname', 'port'}, f'hosts.{name}')
			hosts[name] = host_entry(validate_hostname(a.require_str(node, 'hostname')),
									 a.require_int_in_range(node, 'port', 1, 65535))
		principals: dict[str, principal_config] = {}
		used_paths: dict[str, str] = {}

		def reserve(value: str, field: str) -> str:
			normalized = normalize_file_path(source, value, field)
			if normalized in used_paths:
				raise error_invalid_client_config(source, f'{field} shares a file path with {used_paths[normalized]}')
			used_paths[normalized] = field
			return normalized

		reserve(root_ca, 'paths.path_to_root_certificate')
		reserve(sign_key, 'paths.path_to_sign_key')
		for principal, value in a.require_dict(data, 'principals').items():
			validate_identifier(principal)
			if principal == 'perm':
				raise error_invalid_client_config(source, "Principal 'perm' is reserved for authentication keys")
			node = a.require_dict({principal: value}, principal)
			_known(source, node, {'profile', 'path_to_private_key', 'path_to_public_key',
								 'path_to_certificate', 'default_validity_sec', 'max_validity_sec', 'hosts'},
				   f'principals.{principal}')
			profile = validate_identifier(a.require_str(node, 'profile'))
			maximum = a.require_int_in_range(node, 'max_validity_sec', 10, MAX_VALIDITY_SEC)
			default = a.require_int_in_range(node, 'default_validity_sec', 10, maximum)
			names = a.require_list_of_str(node, 'hosts')
			if len(names) != len(set(names)):
				raise error_invalid_client_config(source, f'principals.{principal}.hosts contains duplicate entries')
			for name in names:
				if name not in hosts:
					raise error_invalid_client_config(source, f'principals.{principal}.hosts references unknown host {name!r}')
			principal_paths = {field: reserve(a.require_str(node, field), f'principals.{principal}.{field}')
						  for field in ('path_to_private_key', 'path_to_public_key', 'path_to_certificate')}
			principals[principal] = principal_config(profile, principal_paths['path_to_private_key'],
										   principal_paths['path_to_public_key'], principal_paths['path_to_certificate'],
										   default, maximum, tuple(names))
		if default_principal not in principals:
			raise error_invalid_client_config(source, 'identity.default_principal must name an configured principal')
		return cls(version, account, device, default_principal, root_ca, sign_key,
				   hostname, port, tls_name, namespace, principals, hosts)

	def _to_dict(self) -> dict[str, Any]:
		return {
			'format_version': self.format_version,
			'identity': {'account': self.account, 'device': self.device, 'default_principal': self.default_principal},
			'paths': {'path_to_root_certificate': self.path_to_root_certificate, 'path_to_sign_key': self.path_to_sign_key},
			'network': {'cert_service_hostname': self.cert_service_hostname, 'cert_service_port': self.cert_service_port,
						'tls_server_name': self.tls_server_name},
			'cert': {'namespace': self.namespace},
			'principals': {principal: {'profile': role.profile, 'path_to_private_key': role.path_to_private_key,
								 'path_to_public_key': role.path_to_public_key, 'path_to_certificate': role.path_to_certificate,
								 'default_validity_sec': role.default_validity_sec, 'max_validity_sec': role.max_validity_sec,
								 'hosts': list(role.hosts)} for principal, role in sorted(self.principals.items())},
			'hosts': {name: {'hostname': host.hostname, 'port': host.port} for name, host in sorted(self.hosts.items())},
		}

	def to_toml(self) -> str:
		"""Validate and serialize, including configs constructed without a loader."""
		data = self.from_dict(self._to_dict())._to_dict()
		lines = [f'format_version = {data.pop("format_version")}']

		def table(keys: tuple[str, ...], values: dict[str, Any]) -> None:
			lines.extend(('', '[' + '.'.join(json.dumps(key, ensure_ascii=False) for key in keys) + ']'))
			for key, value in values.items():
				if not isinstance(value, dict):
					# For our restricted value set (str, int, list[str]), JSON
					# literals are also valid TOML. Keep non-ASCII characters
					# literal to avoid JSON surrogate pairs for non-BMP text.
					if key in comments:
						lines.append(comment_to_str(key))
					lines.append(f'{key} = {json.dumps(value, ensure_ascii=False, allow_nan=False)}')
			for key, value in values.items():
				if isinstance(value, dict):
					table((*keys, key), value)

		for key, values in data.items():
			table((key,), values)
		return '\n'.join(lines) + '\n'

	def __str__(self) -> str:
		return self.to_toml()

	def write(self, path_to_toml: str = DEFAULT_CONFIG_PATH, *, overwrite: bool = False) -> None:
		"""Atomically publish a 0600 config; the parent must already exist."""
		content = self.to_toml()
		path = Path(path_to_toml).expanduser()
		fd, name = tempfile.mkstemp(prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
		temporary = Path(name)
		try:
			with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
				stream.write(content)
				stream.flush()
				os.fsync(stream.fileno())
			if overwrite:
				os.replace(temporary, path)
			else:
				os.link(temporary, path)
		finally:
			temporary.unlink(missing_ok=True)
