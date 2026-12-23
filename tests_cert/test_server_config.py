from pathlib import Path

import pytest

from sdv.org.cert.common.exceptions import error_missing_node_in_config
from sdv.org.cert.server.config import config


def test_nonce_path_is_required_and_absolute(tmp_path):
	example = Path(__file__).resolve().parents[1] / "examples/cert-server.toml"
	text = example.read_text()
	path = tmp_path / "config.toml"
	path.write_text(text)
	assert config.from_toml(str(path)).path_to_nonce_cache == "/var/lib/sdv-org-cert/nonces.sqlite3"
	path.write_text(text.replace('path_to_nonce_cache = "/var/lib/sdv-org-cert/nonces.sqlite3"', ''))
	with pytest.raises(error_missing_node_in_config, match="path_to_nonce_cache"):
		config.from_toml(str(path))
	path.write_text(text.replace('/var/lib/sdv-org-cert/nonces.sqlite3', 'nonces.sqlite3'))
	with pytest.raises(ValueError, match="absolute"):
		config.from_toml(str(path))
