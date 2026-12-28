"""Trusted configuration for the foreground SDV signing service."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from jsonschema import Draft202012Validator, ValidationError

from sdv.org.signer.trusted_file import TrustedFileError, read_trusted_text


DEFAULT_SIGNER_CONFIG_PATH: Final = Path("/etc/sdv/signer/signer.json")
_SCHEMA_PATH: Final = Path(__file__).with_name("schema") / "sdv-signer-config-1.0.0.schema.json"


class SignerConfigurationError(ValueError):
	"""The signer configuration is syntactically invalid or operationally unsafe."""


@dataclass(frozen=True)
class SshKeygenBackendConfig:
	"""Fixed executable and CA-key locations for the ssh-keygen backend."""

	ssh_keygen_path: Path
	ca_key_path: Path


@dataclass(frozen=True)
class SignerConfig:
	"""Parsed service composition settings from one trusted JSON file."""

	policy_path: Path
	state_dir: Path
	socket_path: Path
	socket_group: str
	allowed_peer_users: frozenset[str]
	max_packet_bytes: int
	order_retention_sec: int
	backend: SshKeygenBackendConfig


def _load_schema() -> dict[str, object]:
	try:
		value = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError) as exc:
		raise SignerConfigurationError("could not load signer configuration schema") from exc
	if not isinstance(value, dict):
		raise SignerConfigurationError("signer configuration schema must be an object")
	return cast(dict[str, object], value)


def _absolute_path(value: object, field_name: str) -> Path:
	if not isinstance(value, str) or not Path(value).is_absolute():
		raise SignerConfigurationError(f"{field_name} must be an absolute path")
	return Path(value)


def parse_signer_config(value: object) -> SignerConfig:
	"""Validate and convert one decoded signer configuration object."""
	try:
		Draft202012Validator(_load_schema()).validate(value)
	except ValidationError as exc:
		raise SignerConfigurationError(
			f"signer configuration violates schema: {exc.message}"
		) from exc
	if not isinstance(value, dict):
		raise SignerConfigurationError("signer configuration must be an object")
	backend_value = cast(dict[str, object], value["backend"])
	return SignerConfig(
		policy_path=_absolute_path(value["policy_path"], "policy_path"),
		state_dir=_absolute_path(value["state_dir"], "state_dir"),
		socket_path=_absolute_path(value["socket_path"], "socket_path"),
		socket_group=cast(str, value["socket_group"]),
		allowed_peer_users=frozenset(cast(list[str], value["allowed_peer_users"])),
		max_packet_bytes=cast(int, value["max_packet_bytes"]),
		order_retention_sec=cast(int, value["order_retention_sec"]),
		backend=SshKeygenBackendConfig(
			ssh_keygen_path=_absolute_path(backend_value["ssh_keygen_path"], "backend.ssh_keygen_path"),
			ca_key_path=_absolute_path(backend_value["ca_key_path"], "backend.ca_key_path"),
		),
	)


def load_signer_config(
	path: Path = DEFAULT_SIGNER_CONFIG_PATH,
	*,
	expected_uid: int = 0,
	expected_gid: int = 0,
) -> SignerConfig:
	"""Securely load one root-owned service configuration file."""
	try:
		value = json.loads(
			read_trusted_text(path, expected_uid=expected_uid, expected_gid=expected_gid)
		)
	except TrustedFileError as exc:
		raise SignerConfigurationError(str(exc)) from exc
	except json.JSONDecodeError as exc:
		raise SignerConfigurationError(f"{path} is not valid JSON") from exc
	return parse_signer_config(value)
