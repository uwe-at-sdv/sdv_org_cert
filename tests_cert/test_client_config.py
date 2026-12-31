import copy
import dataclasses
import os
from pathlib import Path
import subprocess
import sys
import tomllib

import pytest

from sdv.org.cert.client.config import config, error_invalid_client_config
from sdv.org.cert.common.exceptions import error_base

EXAMPLE = Path(__file__).resolve().parents[1] / 'examples/cert-client.toml'


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    return tomllib.loads(EXAMPLE.read_text())


def test_roundtrip_and_file_contract(data, tmp_path):
    cfg = config.from_dict(data)
    assert cfg.account == 'alice'
    assert cfg.device == 'notebook'
    assert cfg.default_principal == 'office'
    assert cfg.principals['office'].hosts == ('neoguul',)
    assert cfg.path_to_sign_key == str(tmp_path / '.ssh/id_ed25519_alice_notebook_perm_sdv_org_cert')
    assert list(tmp_path.iterdir()) == []  # No keys, certs or directories required to load.
    output = tmp_path / 'client.toml'
    cfg.write(str(output))
    assert config.from_toml(str(output)) == cfg
    assert config.from_dict(tomllib.loads(str(cfg))) == cfg
    assert type(tomllib.loads(cfg.to_toml())['network']['cert_service_port']) is int
    assert output.stat().st_mode & 0o777 == 0o600


def test_multiple_principals_share_profile_and_host(data):
    role = copy.deepcopy(data['principals']['office'])
    for key in ('path_to_private_key', 'path_to_public_key', 'path_to_certificate'):
        role[key] = role[key].replace('_office', '_admin')
    data['principals']['admin'] = role
    data['identity']['default_principal'] = 'admin'
    cfg = config.from_dict(data)
    assert cfg.principals['admin'].profile == cfg.principals['office'].profile
    assert config.from_dict(tomllib.loads(cfg.to_toml())) == cfg


def test_tls_name_and_ssh_target_are_separate(data):
    data['network']['cert_service_hostname'] = '192.0.2.10'
    data['network']['tls_server_name'] = 'cert.example.org'
    cfg = config.from_dict(data)
    assert cfg.cert_service_hostname == '192.0.2.10'
    assert cfg.tls_server_name == 'cert.example.org'
    assert cfg.hosts['neoguul'].hostname == 'ssh.example.org'
    del data['network']['tls_server_name']
    assert config.from_dict(data).tls_server_name == '192.0.2.10'


def test_no_target_host_requirement(data):
    data['principals']['office']['hosts'] = []
    data['hosts'] = {}
    cfg = config.from_dict(data)
    assert cfg.principals['office'].hosts == ()
    assert not hasattr(cfg, 'target_host')
    assert config.from_dict(tomllib.loads(cfg.to_toml())) == cfg


@pytest.mark.parametrize('path,value', [
    (('format_version',), 0), (('format_version',), 2), (('format_version',), True),
    (('format_version',), '1'),
    (('identity', 'account'), '../alice'), (('identity', 'device'), ''),
    (('identity', 'default_principal'), 'unknown'),
    (('network', 'cert_service_port'), 0), (('network', 'cert_service_port'), 65536),
    (('network', 'cert_service_port'), True), (('network', 'cert_service_port'), '31820'),
    (('network', 'cert_service_hostname'), 'https://cert.example.org'),
    (('network', 'tls_server_name'), '%h'),
    (('cert', 'namespace'), ''), (('cert', 'namespace'), 'test\nnamespace'),
    (('paths', 'path_to_sign_key'), 'relative/key'),
    (('paths', 'path_to_sign_key'), '~someone/.ssh/key'),
    (('paths', 'path_to_sign_key'), ''), (('paths', 'path_to_sign_key'), '/'),
    (('paths', 'path_to_sign_key'), '/tmp/key\nfile'),
    (('principals', 'office', 'profile'), '*'),
    (('principals', 'office', 'default_validity_sec'), 9),
    (('principals', 'office', 'default_validity_sec'), 43201),
    (('principals', 'office', 'default_validity_sec'), True),
    (('principals', 'office', 'max_validity_sec'), 31536001),
    (('principals', 'office', 'hosts'), ['unknown']),
    (('principals', 'office', 'hosts'), ['neoguul', 'neoguul']),
    (('principals', 'office', 'hosts'), '*'),
    (('hosts', 'neoguul', 'port'), 0),
    (('hosts', 'neoguul', 'hostname'), 'host\nProxyCommand evil'),
    (('identity',), []), (('principals', 'office'), []), (('hosts', 'neoguul'), 'invalid'),
])
def test_invalid_values(data, path, value):
    node = data
    for part in path[:-1]:
        node = node[part]
    node[path[-1]] = value
    with pytest.raises(error_base):
        config.from_dict(data)


@pytest.mark.parametrize('section', [None, 'identity', 'paths', 'network', 'cert', 'principals.office', 'hosts.neoguul'])
def test_unknown_fields(data, section):
    node = data
    if section:
        for part in section.split('.'):
            node = node[part]
    node['typo'] = 'unexpected'
    with pytest.raises(error_base, match='typo'):
        config.from_dict(data)


@pytest.mark.parametrize('section', ['format_version', 'identity', 'paths', 'network', 'cert', 'principals', 'hosts'])
def test_required_sections(data, section):
    del data[section]
    with pytest.raises(error_base):
        config.from_dict(data)


def test_each_required_field(data):
    for path in [('identity',), ('paths',), ('network',), ('cert',), ('principals', 'office'), ('hosts', 'neoguul')]:
        node = data
        for key in path:
            node = node[key]
        for field in node:
            if field == 'tls_server_name':
                continue
            changed = copy.deepcopy(data)
            target = changed
            for key in path:
                target = target[key]
            del target[field]
            with pytest.raises(error_base):
                config.from_dict(changed)


def test_reserved_role_and_empty_principals(data):
    data['principals']['perm_sdv_org_cert'] = data['principals'].pop('office')
    data['identity']['default_principal'] = 'perm_sdv_org_cert'
    with pytest.raises(error_invalid_client_config, match='reserved'):
        config.from_dict(data)
    data['principals'] = {}
    with pytest.raises(error_invalid_client_config, match='configured principal'):
        config.from_dict(data)


@pytest.mark.parametrize('collision', ['auth', 'ca', 'other_role', 'normalized'])
def test_output_paths_cannot_overwrite_input_keys(data, collision):
    role = data['principals']['office']
    if collision == 'auth':
        role['path_to_certificate'] = data['paths']['path_to_sign_key']
    elif collision == 'ca':
        role['path_to_certificate'] = data['paths']['path_to_root_certificate']
    elif collision == 'normalized':
        role['path_to_certificate'] = '~/.ssh/sub/../id_ed25519_alice_notebook_office'
    else:
        data['principals']['admin'] = copy.deepcopy(role)
    with pytest.raises(error_invalid_client_config, match='shares a file path'):
        config.from_dict(data)


def test_toml_escaping_and_stable_serialization(data):
    data['paths']['path_to_root_certificate'] = '/tmp/Grüße "CA" \\ 🚀.crt'
    data['cert']['namespace'] = 'sdv "test" \\ Grüße 🚀'
    cfg = config.from_dict(data)
    assert config.from_dict(tomllib.loads(cfg.to_toml())) == cfg
    assert cfg.to_toml() == cfg.to_toml()


def test_writer_validates_directly_constructed_data(data, tmp_path):
    cfg = dataclasses.replace(config.from_dict(data), cert_service_port=True)
    path = tmp_path / 'invalid.toml'
    with pytest.raises(error_base):
        cfg.write(str(path))
    assert not path.exists()


def test_atomic_writer_conflicts_and_symlinks(data, tmp_path, monkeypatch):
    cfg = config.from_dict(data)
    target = tmp_path / 'client.toml'
    target.write_text('keep')
    with pytest.raises(FileExistsError):
        cfg.write(str(target))
    assert target.read_text() == 'keep'
    cfg.write(str(target), overwrite=True)
    assert config.from_toml(str(target)) == cfg
    link = tmp_path / 'link.toml'
    link.symlink_to(target)
    with pytest.raises(FileExistsError):
        cfg.write(str(link))
    cfg.write(str(link), overwrite=True)
    assert not link.is_symlink()
    def fail(*args, **kwargs):
        raise OSError('simulated publish failure')
    monkeypatch.setattr(os, 'replace', fail)
    before = target.read_bytes()
    with pytest.raises(OSError, match='simulated'):
        cfg.write(str(target), overwrite=True)
    assert target.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ['client.toml', 'link.toml']


def test_duplicate_toml_and_legacy_format_rejected(tmp_path):
    path = tmp_path / 'config.toml'
    path.write_text('format_version=1\nformat_version=1\n')
    with pytest.raises(tomllib.TOMLDecodeError):
        config.from_toml(str(path))
    path.write_text('[paths]\npath_to_sign_key="/tmp/key"\n')
    with pytest.raises(error_base, match='format_version'):
        config.from_toml(str(path))


def test_loading_does_not_import_server_modules(tmp_path):
    source = str(EXAMPLE.parents[1] / 'src')
    path = tmp_path / 'client.toml'
    path.write_bytes(EXAMPLE.read_bytes())
    result = subprocess.run([sys.executable, '-I', '-c',
        'import sys; sys.path.insert(0, sys.argv[1]); '
        'from sdv.org.cert.client.config import config; '
        'config.from_toml(sys.argv[2]); '
        'assert not any(n.startswith("sdv.org.cert.server") for n in sys.modules)',
        source, str(path)], capture_output=True, text=True, cwd=tmp_path)
    assert result.returncode == 0, result.stderr
