from pathlib import Path
import tomllib

import pytest

from sdv.org.cert.client import get_certificate
from sdv.org.cert.client.config import config


@pytest.fixture
def client_config():
	path = Path(__file__).resolve().parents[1] / 'examples/cert-client.toml'
	return config.from_dict(tomllib.loads(path.read_text(encoding='utf-8')))


def test_cli_uses_configured_default_principal_and_validity(client_config, monkeypatch, capsys):
	calls = []
	class FakeClient:
		def __init__(self, cfg):
			assert cfg is client_config
		async def fetch_certificate(self, principal, *, validity_sec):
			calls.append((principal, validity_sec))
			return Path('/tmp/alice-office-cert.pub')

	monkeypatch.setattr(get_certificate.config, 'from_toml', lambda path: client_config)
	monkeypatch.setattr(get_certificate, 'certificate_client', FakeClient)

	assert get_certificate.main([]) == 0
	assert calls == [('office', None)]
	assert 'office' in capsys.readouterr().out


def test_cli_passes_explicit_principal_validity_and_config(client_config, monkeypatch):
	calls = []
	class FakeClient:
		def __init__(self, cfg):
			pass
		async def fetch_certificate(self, principal, *, validity_sec):
			calls.append((principal, validity_sec))
			return Path('/tmp/alice-admin-cert.pub')

	monkeypatch.setattr(get_certificate.config, 'from_toml', lambda path: client_config)
	monkeypatch.setattr(get_certificate, 'certificate_client', FakeClient)

	assert get_certificate.main(['--config', '/tmp/client.toml', '--principal', 'admin', '--validity-sec', '600']) == 0
	assert calls == [('admin', 600)]


def test_cli_reports_failure_without_traceback(monkeypatch, capsys):
	def fail(_path):
		raise OSError('config cannot be read')
	monkeypatch.setattr(get_certificate.config, 'from_toml', fail)

	assert get_certificate.main([]) == 1
	assert 'config cannot be read' in capsys.readouterr().err
