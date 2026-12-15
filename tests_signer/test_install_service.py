from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from sdv.org.signer.signing.config import parse_signer_config
from sdv.org.signer.signing.install_service import render_unit, write_unit


EXAMPLE_CONFIG = Path(__file__).parents[1] / 'examples/signer.json'


def _config():
	return parse_signer_config(json.loads(EXAMPLE_CONFIG.read_text()))


def test_unit_uses_selected_config_and_environment():
	config = replace(_config(), socket_path=Path('/run/sdv-signer-test/signer.sock'),
		state_dir=Path('/var/lib/sdv-signer-test'), socket_group='users')
	unit = render_unit(config, Path('/etc/sdv/signer/test.json'), Path('/opt/signer/bin/sdv-signer'))
	assert 'ExecStart="/opt/signer/bin/sdv-signer" --config "/etc/sdv/signer/test.json"' in unit
	assert 'RuntimeDirectory=sdv-signer-test\n' in unit
	assert 'StateDirectory=sdv-signer-test\n' in unit
	assert 'Group=users\n' in unit
	assert 'KillMode=mixed\n' in unit
	assert 'TimeoutStopSec=60\n' in unit
	assert 'StateDirectoryMode=0700\n' in unit


def test_unit_quotes_literal_paths():
	unit = render_unit(_config(), Path('/etc/with space/%n-$USER-".json'), Path('/opt/signer/bin/sdv-signer'))
	assert '--config "/etc/with space/%%n-$$USER-\\".json"' in unit


@pytest.mark.parametrize('changes', [
	{'socket_path': Path('/run/signer.sock')},
	{'state_dir': Path('/var/lib')},
	{'state_dir': Path('/var/lib/signer/../other')},
	{'socket_group': 'users\nExecStart=/bin/false'},
])
def test_unit_rejects_unsafe_directory_or_group(changes):
	with pytest.raises(ValueError):
		render_unit(replace(_config(), **changes), Path('/etc/signer.json'), Path('/bin/sdv-signer'))


def test_unit_rejects_newline_in_config_path():
	with pytest.raises(ValueError):
		render_unit(_config(), Path('/etc/signer\n.json'), Path('/bin/sdv-signer'))


def test_install_preserves_custom_unit_until_explicit_replacement(tmp_path):
	destination = tmp_path / 'sdv-signer.service'
	assert write_unit('first\n', destination)
	assert destination.stat().st_mode & 0o777 == 0o644
	assert not write_unit('first\n', destination)
	with pytest.raises(FileExistsError):
		write_unit('second\n', destination)
	assert destination.read_text() == 'first\n'
	assert write_unit('second\n', destination, replace=True)
	assert destination.read_text() == 'second\n'
	assert list(tmp_path.iterdir()) == [destination]


def test_install_refuses_unit_symlink_even_with_force(tmp_path):
	target = tmp_path / 'target'
	target.write_text('custom unit')
	destination = tmp_path / 'sdv-signer.service'
	destination.symlink_to(target)
	with pytest.raises(ValueError, match='symlink'):
		write_unit('replacement', destination, replace=True)
	assert target.read_text() == 'custom unit'
