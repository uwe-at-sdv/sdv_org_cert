import json
from pathlib import Path

import pytest

from sdv.org.cert.common.exceptions import error_base
from sdv.org.cert.server.config import config, provisioning_config
from sdv.org.cert.tools import gen_provisioning_script as generator


@pytest.fixture
def provisioning_file(tmp_path):
    paths = {}
    for name in ('trusted_ca_certificate', 'profiles', 'hosts', 'client_instructions', 'ssh_ca_public_key'):
        path = tmp_path / name
        path.write_text('test content')
        paths['path_to_' + name] = str(path)
    Path(paths['path_to_ssh_ca_public_key']).write_text(
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKvvR4WWPF3FbcLZkiai363+3w8CMYd0Fo5/G+L3Zqow ca@test\n')
    Path(paths['path_to_profiles']).write_text('[accounts]\n[profiles]\n')
    Path(paths['path_to_hosts']).write_text('[hosts.neoguul]\nhostname="localhost"\nport=22\n')
    path = tmp_path / 'config.toml'
    path.write_text('[paths]\n' + '\n'.join(f'{key}={json.dumps(value)}' for key, value in paths.items()) +
                    '\n[network]\ncert_service_hostname="cert.example.org"\nport=31820\n'
                    '[cert]\nnamespace="sdv-cert"\n[provisioning]\nadmin_name="Admin"\nadmin_email="admin@example.org"\n')
    return path


def test_provisioning_needs_no_runtime_config_or_private_keys(provisioning_file):
    cfg = provisioning_config.from_toml(str(provisioning_file))
    cfg.ensure_paths()
    assert cfg.cert_service_hostname == 'cert.example.org'
    assert cfg.port == 31820
    assert not hasattr(cfg, 'path_to_ssh_ca')
    assert not hasattr(cfg, 'path_to_server_private_key')
    with pytest.raises(error_base):
        config.from_toml(str(provisioning_file))


@pytest.mark.parametrize('node', [
    'path_to_trusted_ca_certificate', 'path_to_hosts',
    'path_to_profiles', 'cert_service_hostname', 'port', 'admin_name', 'admin_email', 'namespace',
])
def test_provisioning_required_fields(provisioning_file, node):
    lines = provisioning_file.read_text().splitlines()
    provisioning_file.write_text('\n'.join(line for line in lines if not line.startswith(node + '=')))
    with pytest.raises(error_base):
        provisioning_config.from_toml(str(provisioning_file))


@pytest.mark.parametrize('node', ['path_to_trusted_ca_certificate', 'path_to_profiles',
                                  'path_to_hosts', 'path_to_client_instructions',
                                  'path_to_ssh_ca_public_key'])
def test_provisioning_checks_its_own_files(provisioning_file, node):
    cfg = provisioning_config.from_toml(str(provisioning_file))
    Path(getattr(cfg, node)).unlink()
    with pytest.raises(FileNotFoundError):
        cfg.ensure_paths()


@pytest.mark.parametrize('extra', ['', '\n[provisioning]\nadmin_name=[]\nadmin_email=false\n'])
def test_runtime_loader_ignores_provisioning_fields(tmp_path, extra):
    example = Path(__file__).resolve().parents[1] / 'examples/cert-server.toml'
    text = example.read_text().split('[provisioning]')[0]
    ignored = ('path_to_trusted_ca_certificate', 'path_to_client_instructions',
               'path_to_hosts', 'cert_service_hostname')
    text = '\n'.join(line for line in text.splitlines() if not line.startswith(ignored))
    # All runtime files are readable, but no provisioning file exists.
    data = tmp_path / 'runtime-file'
    data.write_text('runtime')
    data.chmod(0o600)
    import re
    text = re.sub(r'(path_to_(?!nonce_cache)\w+) = "[^"]*"',
                  lambda match: match[1] + ' = ' + json.dumps(str(data)), text)
    path = tmp_path / 'runtime.toml'
    path.write_text(text + extra)
    cfg = config.from_toml(str(path))
    cfg.ensure_paths()
    assert not hasattr(cfg, 'admin_email')
    with pytest.raises(error_base):
        provisioning_config.from_toml(str(path))


def test_generator_uses_provisioning_loader(provisioning_file, tmp_path, monkeypatch, capsys):
    output = tmp_path / 'generated.py'
    # This file has no runtime sections or private key paths.
    assert generator.main(['--config', str(provisioning_file), '--output', str(output)]) == 0
    script = output.read_text()
    compile(script, str(output), 'exec')
    import runpy
    import subprocess
    import sys
    data = runpy.run_path(str(output))['provisioning_data']
    assert data['cert_service_hostname'] == 'cert.example.org'
    assert data['cert_service_port'] == 31820
    assert data['namespace'] == 'sdv-cert'
    assert 'from sdv.' not in script
    # Isolated Python without site-packages verifies the standalone contract.
    subprocess.run([sys.executable, '-I', '-S', str(output), '--help'], check=True, capture_output=True)
    assert 'test content' in script


def test_packaged_instructions_default(provisioning_file, capsys):
    text = provisioning_file.read_text()
    provisioning_file.write_text('\n'.join(line for line in text.splitlines()
                                            if not line.startswith('path_to_client_instructions=')))
    assert generator.main(['--config', str(provisioning_file)]) == 0
    result = capsys.readouterr()
    assert result.err == ''
    namespace = {'__name__': 'test_generated'}
    exec(compile(result.out, '<generated>', 'exec'), namespace)
    instructions = namespace['provisioning_data']['client_instructions']
    assert 'admin@example.org' in instructions
    assert ':AUTH_PUBLIC_KEY:' in instructions
    assert ':ADMIN_EMAIL:' not in instructions


def test_output_config_override_and_force(provisioning_file, tmp_path, capsys):
    configured = tmp_path / 'configured.py'
    with provisioning_file.open('a') as stream:
        stream.write('path_to_provisioning_script=' + json.dumps(str(configured)) + '\n')
    args = ['--config', str(provisioning_file)]
    assert generator.main(args) == 0
    result = capsys.readouterr()
    assert result.out == ''
    assert str(configured) in result.err
    configured.write_text('old content')
    assert generator.main(args) == 1
    assert configured.read_text() == 'old content'
    assert 'Provisioning failed' in capsys.readouterr().err
    assert generator.main([*args, '--force']) == 0
    assert configured.read_text().startswith('#!/usr/bin/env python3')
    capsys.readouterr()
    configured.write_text('keep')
    assert generator.main([*args, '--output', '-']) == 0
    assert capsys.readouterr().out.startswith('#!/usr/bin/env python3')
    assert configured.read_text() == 'keep'
    override = tmp_path / 'override.py'
    assert generator.main([*args, '--output', str(override)]) == 0
    assert override.exists()
    assert configured.read_text() == 'keep'


@pytest.mark.parametrize('value', ['', 'relative.py', '-', 123])
def test_invalid_config_output_path(provisioning_file, value):
    with provisioning_file.open('a') as stream:
        stream.write('path_to_provisioning_script=' + json.dumps(value) + '\n')
    with pytest.raises((ValueError, error_base)):
        provisioning_config.from_toml(str(provisioning_file))


def test_render_special_characters_without_reexpansion(provisioning_file, capsys):
    from dataclasses import replace
    cfg = provisioning_config.from_toml(str(provisioning_file))
    snapshot = generator.load_snapshot(cfg)
    text = '\n\r\x00"\'\\Ü __PROVISIONING_JSON__ :ADMIN_NAME: :USERDIR:'
    snapshot = replace(snapshot, trusted_ca_certificate=text, admin_name=text,
                       client_instructions=text)
    script = generator.render_script(generator.read_resource('provisioning_script.py.in'), snapshot)
    namespace = {'__name__': 'test_generated'}
    exec(compile(script, '<generated>', 'exec'), namespace)
    assert namespace['provisioning_data']['trusted_ca_certificate'] == text
    assert namespace['provisioning_data']['client_instructions'] == text
    assert capsys.readouterr().out == ''  # Import does not run main().
    assert generator.expand_admin_instructions(':ADMIN_NAME: :ADMIN_EMAIL: :USERDIR:',
                                                ':ADMIN_EMAIL:', 'a@example.org') == (
        ':ADMIN_EMAIL: a@example.org :USERDIR:')


@pytest.mark.parametrize('template', ['', '__PROVISIONING_JSON__ __PROVISIONING_JSON__',
                                      'invalid python __PROVISIONING_JSON__'])
def test_invalid_template(provisioning_file, template):
    snapshot = generator.load_snapshot(provisioning_config.from_toml(str(provisioning_file)))
    with pytest.raises((ValueError, SyntaxError)):
        generator.render_script(template, snapshot)


def test_missing_resource_does_not_publish(provisioning_file, tmp_path, monkeypatch, capsys):
    def missing(name):
        raise FileNotFoundError(name)
    monkeypatch.setattr(generator, 'read_resource', missing)
    output = tmp_path / 'output.py'
    assert generator.main(['--config', str(provisioning_file), '--output', str(output)]) == 1
    assert not output.exists()
    assert capsys.readouterr().out == ''


def test_atomic_output_cleanup_and_symlinks(tmp_path, monkeypatch):
    import os
    target = tmp_path / 'target.py'
    victim = tmp_path / 'victim.py'
    victim.write_text('keep')
    target.symlink_to(victim)
    with pytest.raises(FileExistsError):
        generator.write_script(target, 'x = 1\n')
    assert victim.read_text() == 'keep'
    generator.write_script(target, 'x = 1\n', force=True)
    assert not target.is_symlink()
    assert victim.read_text() == 'keep'
    assert target.stat().st_mode & 0o777 == 0o600
    def fail_replace(*args, **kwargs):
        raise OSError('simulated publish failure')
    monkeypatch.setattr(os, 'replace', fail_replace)
    with pytest.raises(OSError, match='simulated'):
        generator.write_script(target, 'x = 2\n', force=True)
    assert target.read_text() == 'x = 1\n'
    assert sorted(p.name for p in tmp_path.iterdir()) == ['target.py', 'victim.py']
    with pytest.raises(SyntaxError):
        generator.write_script(target, 'not python code', force=True)
    assert target.read_text() == 'x = 1\n'


def test_competing_writers_do_not_overwrite(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    target = tmp_path / 'target.py'
    def write(number):
        try:
            generator.write_script(target, f'value = {number}\n')
        except FileExistsError:
            return None
        return number
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(write, range(4)))
    winners = [number for number in results if number is not None]
    assert len(winners) == 1
    assert target.read_text() == f'value = {winners[0]}\n'
    assert list(tmp_path.iterdir()) == [target]
