from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from sdv.org.signer.signing.config import (
	SignerConfigurationError,
	load_signer_config,
	parse_signer_config,
)


EXAMPLE_CONFIG_PATH = Path(__file__).parents[1] / "examples/signer.json"


def _config_value() -> dict[str, object]:
	return json.loads(EXAMPLE_CONFIG_PATH.read_text(encoding="utf-8"))


def test_example_config_parses_to_fixed_service_paths() -> None:
	config = parse_signer_config(_config_value())
	assert config.policy_path == Path("/etc/sdv/signer/entitled_for_certificate.json")
	assert config.state_dir == Path("/var/lib/sdv-signer")
	assert config.backend.ssh_keygen_path == Path("/usr/bin/ssh-keygen")
	assert config.backend.ca_key_path == Path("/etc/sdv/signer/ssh_user_ca")
	assert config.socket_group == "sdv-delivery"
	assert config.allowed_peer_users == frozenset({"sdv-delivery"})


@pytest.mark.parametrize("field_name", ["policy_path", "state_dir", "socket_path"])
def test_config_rejects_non_absolute_service_path(field_name: str) -> None:
	value = _config_value()
	value[field_name] = "relative/path"
	with pytest.raises(SignerConfigurationError, match="violates schema"):
		parse_signer_config(value)


def test_loader_accepts_safe_config_owned_by_expected_test_user(tmp_path: Path) -> None:
	config_path = tmp_path / "signer.json"
	config_path.write_text(json.dumps(_config_value()), encoding="utf-8")
	config_path.chmod(0o644)
	config = load_signer_config(
		config_path,
		expected_uid=os.getuid(),
		expected_gid=os.getgid(),
	)
	assert config.max_packet_bytes == 65536


def test_loader_rejects_group_writable_config(tmp_path: Path) -> None:
	config_path = tmp_path / "signer.json"
	config_path.write_text(json.dumps(_config_value()), encoding="utf-8")
	config_path.chmod(0o664)
	with pytest.raises(SignerConfigurationError, match="writable by group"):
		load_signer_config(
			config_path,
			expected_uid=os.getuid(),
			expected_gid=os.getgid(),
		)
