from sdv.sec.util.signed_frame import HEADER_SIZE
import asyncio
import dataclasses
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from sdv.org.cert.common.exceptions import (
	error_missing_node_in_config,
	error_type_mismatch_in_config,
	error_unknown_extension_in_config,
	error_unknown_node_in_config,
)
from sdv.org.cert.common.protocol import create_header, request_gen_certificate, response_certificate
from sdv.org.cert.server import profiles, sign
from sdv.org.cert.server import main as server
from sdv.sec.util.nonce import NonceStore
from sdv.org.cert.client.legacy_config import config as client_config


def write_profile(tmp_path, fields, extensions=""):
	path = tmp_path / "profiles.toml"
	path.write_text(
		'[accounts.alice]\nallowed_principals=["alice"]\n'
		'[profiles.test]\nallowed_accounts=["alice"]\n'
		'allowed_principals=["alice"]\nallowed_hosts=["office"]\n'
		'max_validity_sec=600\n' + fields + '\n[profiles.test.extensions]\n' + extensions,
		encoding="utf-8",
	)
	return path


@pytest.mark.parametrize("fields, error, field", [
	("", error_missing_node_in_config, "force-command"),
	('force-command = false', error_type_mismatch_in_config, "force-command"),
	('force-command = 42', error_type_mismatch_in_config, "force-command"),
	('force-command = []', error_type_mismatch_in_config, "force-command"),
	('force-comand = ""', error_unknown_node_in_config, "force-comand"),
	('force_command = ""', error_unknown_node_in_config, "force_command"),
	('force-command = ""\nforce-comand = "backup"', error_unknown_node_in_config, "force-comand"),
])
def test_invalid_force_command_config(tmp_path, fields, error, field):
	path = write_profile(tmp_path, fields)
	with pytest.raises(error) as caught:
		profiles.profile_config.from_toml(str(path))
	assert str(path) in str(caught.value)
	assert field in str(caught.value)


@pytest.mark.parametrize("extensions, error", [
	('permit-ptty = true', error_unknown_extension_in_config),
	('permit-pty = "true"', error_type_mismatch_in_config),
])
def test_invalid_extensions(tmp_path, extensions, error):
	path = write_profile(tmp_path, 'force-command = ""', extensions)
	with pytest.raises(error):
		profiles.profile_config.from_toml(str(path))


def test_extensions_table_is_required(tmp_path):
	path = write_profile(tmp_path, 'force-command = ""')
	path.write_text(path.read_text().replace("[profiles.test.extensions]", ""))
	with pytest.raises(error_missing_node_in_config, match="extensions"):
		profiles.profile_config.from_toml(str(path))


def test_example_profile_loads(tmp_path):
	path = Path(__file__).resolve().parents[1] / "examples" / "cert-profiles.toml"
	copy = tmp_path / "profiles.toml"
	copy.write_bytes(path.read_bytes())
	profile = profiles.profile_config.from_toml(str(copy)).profiles["full"]
	assert profile.force_command == ""
	assert profile.enabled_extensions == ("permit-pty",)


@pytest.fixture(scope="module")
def ssh_keys(tmp_path_factory):
	ssh_keygen = shutil.which("ssh-keygen")
	if ssh_keygen is None:
		pytest.skip("ssh-keygen needed for certificate integration tests")
	directory = tmp_path_factory.mktemp("profile-keys")
	for name in ("ca", "user"):
		subprocess.run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(directory / name)],
			check=True, capture_output=True, timeout=10)
	return ssh_keygen, directory / "ca", (directory / "user.pub").read_text().strip()


@pytest.mark.parametrize("command", ["", '/usr/local/bin/backup --label "office backup"'])
@pytest.mark.parametrize("enabled", [(), ("permit-pty",), profiles.KNOWN_EXTENSIONS])
def test_issued_certificate_enforces_profile(tmp_path, monkeypatch, ssh_keys, command, enabled):
	ssh_keygen, ca, public_key = ssh_keys
	# Include explicit false as well as omitted extensions in the coverage.
	extensions = "\n".join(
		f"{name} = {str(name in enabled).lower()}" for name in profiles.KNOWN_EXTENSIONS
	) if enabled else ""
	path = write_profile(tmp_path, "force-command = " + json.dumps(command), extensions)
	policy = profiles.profile_config.from_toml(str(path))
	assert policy.profiles["test"].force_command == command
	monkeypatch.setattr(profiles, "the_profile_config", policy)
	monkeypatch.setattr(sign, "get_config", lambda: SimpleNamespace(
		path_to_ssh_keygen=ssh_keygen, path_to_ssh_ca=str(ca), max_clock_skew_sec=30,
	))
	req = request_gen_certificate(account="alice",
		profile="test", public_key=public_key, principal="alice", validity_sec=60)
	certificate = tmp_path / "issued-cert.pub"
	certificate.write_text(sign.sign(req), encoding="utf-8")
	inspection = subprocess.run([ssh_keygen, "-L", "-f", str(certificate)],
		check=True, capture_output=True, text=True, timeout=10, env={**os.environ, "LC_ALL": "C"}).stdout
	critical, extension_text = inspection.split("Critical Options:", 1)[1].split("Extensions:", 1)
	assert critical.strip() == (f"force-command {command}" if command else "(none)")
	actual_extensions = {line.strip() for line in extension_text.splitlines() if line.strip()}
	assert actual_extensions == (set(enabled) if enabled else {"(none)"})


def test_client_config_needs_no_signer(tmp_path):
	path = tmp_path / "client.toml"
	path.write_text('[paths]\npath_to_root_certificate="/tmp/root.crt"\n'
		'path_to_sign_key="/tmp/user"\ndir_public_keys="/tmp/keys"\n'
		'[network]\ncert_service_hostname="localhost"\ncert_service_port=31820\n')
	config = client_config.from_toml(str(path))
	assert config.path_to_sign_key == "/tmp/user"
	assert not hasattr(config, "signer")


@pytest.mark.parametrize("account, expected_status, storage_error", [
	("alice", "OK", False), ("bob", "ERROR", False), ("alice", "ERROR", True),
])
def test_request_signature_must_authenticate_account(tmp_path, monkeypatch, ssh_keys, account, expected_status, storage_error):
	ssh_keygen, ca, public_key = ssh_keys
	# Use the user key for request authentication, never the temporary CA key.
	user_key = ca.parent / "user"
	registry = tmp_path / "allowed_signers"
	registry.write_text(f"alice {public_key}\n")
	config = SimpleNamespace(path_to_ssh_keygen=ssh_keygen,
		path_to_allowed_signers=str(registry), namespace="test-account",
		max_length_of_request=8192, debug=False)
	monkeypatch.setattr(sign, "get_config", lambda: config)
	monkeypatch.setattr(server, "get_config", lambda: config)
	cache = NonceStore(str(tmp_path / "nonces.sqlite3"), max_clock_skew_sec=30)
	monkeypatch.setattr(server, "the_nonce_cache", cache)
	if storage_error:
		def fail_store(*args):
			raise sqlite3.OperationalError("disk full")
		monkeypatch.setattr(cache, "check_and_store", fail_store)
	signed_accounts = []
	def issue(req):
		signed_accounts.append(req.account)
		return "test certificate"
	monkeypatch.setattr(server, "sign", issue)
	req = request_gen_certificate(account=account, profile="test",
		public_key=public_key, principal="alice", validity_sec=60)
	assert "signer" not in req.to_json_object()
	assert request_gen_certificate.from_bytes(req.to_bytes()) == req
	payload = req.to_bytes()
	header = create_header("REQ_CERT", 0x01000000, len(payload), 0)
	signature = sign.sign_data(header.to_bytes() + payload, str(user_key), config.namespace)
	packet = dataclasses.replace(header, signature_length=len(signature)).to_bytes() + payload + signature

	class Writer:
		def __init__(self):
			self.data = bytearray()
			self.closed = False
		def get_extra_info(self, name):
			return None
		def is_closing(self):
			return self.closed
		def write(self, data):
			self.data.extend(data)
		async def drain(self):
			pass
		def close(self):
			self.closed = True
		async def wait_closed(self):
			pass
	writer = Writer()
	async def run():
		reader = asyncio.StreamReader()
		reader.feed_data(packet)
		reader.feed_eof()
		await server.handle_client(reader, writer)
	try:
		asyncio.run(run())
	finally:
		cache.close()
	response = response_certificate.from_bytes(bytes(writer.data[HEADER_SIZE:]))
	assert response.status == expected_status
	assert signed_accounts == ([account] if expected_status == "OK" else [])
	assert writer.closed
