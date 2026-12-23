from pathlib import Path

import pytest

from sdv.org.cert.server import install_service


def test_render_uses_current_server_and_escaped_paths():
	text = install_service.render_unit(Path('/etc/cert with space/%n-$USER.toml'), Path('/opt/venv/bin/sdv_org_cert_server'))
	assert 'ExecStart="/opt/venv/bin/sdv_org_cert_server" --config "/etc/cert with space/%%n-$$USER.toml"' in text
	assert 'KillSignal=SIGINT\n' in text
	assert 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n' in text
	assert 'RuntimeDirectory=' not in text
	assert 'StateDirectory=sdv-org-cert\n' in text
	assert 'StateDirectoryMode=0700\n' in text


@pytest.mark.parametrize('path', [Path('relative'), Path('/etc/config\nExecStart=bad')])
def test_rejects_bad_unit_path(path):
	with pytest.raises(ValueError):
		install_service.render_unit(path, Path('/opt/venv/bin/sdv_org_cert_server'))


def test_write_is_idempotent_and_preserves_existing_custom_unit(tmp_path):
	unit = tmp_path / 'sdv-org-cert.service'
	assert install_service.write_unit('original', unit)
	assert unit.stat().st_mode & 0o777 == 0o644
	assert not install_service.write_unit('original', unit)
	with pytest.raises(FileExistsError):
		install_service.write_unit('different', unit)
	assert unit.read_text() == 'original'
	assert install_service.write_unit('different', unit, replace=True)
	assert unit.read_text() == 'different'
	assert list(tmp_path.iterdir()) == [unit]


def test_symlink_not_replaced_even_with_force(tmp_path):
	unit = tmp_path / 'sdv-org-cert.service'
	unit.symlink_to('/dev/null')
	with pytest.raises(ValueError):
		install_service.write_unit('new', unit, replace=True)
	assert unit.is_symlink()


def test_preview_does_not_need_config_or_root(monkeypatch, capsys):
	monkeypatch.setattr(install_service.os, 'geteuid', lambda: 1000)
	monkeypatch.setattr(install_service.subprocess, 'run', lambda *a, **k: pytest.fail('must not execute anything'))
	assert install_service.main(['--dry-run', '--config', '/missing/config.toml']) == 0
	assert '/missing/config.toml' in capsys.readouterr().out


def test_failed_preflight_does_not_install_unit(tmp_path, monkeypatch):
	import subprocess
	unit = tmp_path / 'sdv-org-cert.service'
	executable = tmp_path / 'bin/sdv_org_cert_server'
	executable.parent.mkdir()
	executable.write_text('#!/bin/sh\nexit 2\n')
	executable.chmod(0o755)
	monkeypatch.setattr(install_service.sys, 'prefix', str(tmp_path))
	monkeypatch.setattr(install_service.os, 'geteuid', lambda: 0)
	monkeypatch.setattr(install_service, 'UNIT_PATH', unit)
	def fail(command, **kwargs):
		assert command[-1] == '--check-config'
		raise subprocess.CalledProcessError(2, command)
	monkeypatch.setattr(install_service.subprocess, 'run', fail)
	assert install_service.main([]) == 2
	assert not unit.exists()
