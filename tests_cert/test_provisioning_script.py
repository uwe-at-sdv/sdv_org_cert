"""Exercise the generated, standalone script against an isolated HOME."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import types

import pytest

from sdv.org.cert.tools.gen_provisioning_script import read_resource


@pytest.fixture(scope='module')
def ca(tmp_path_factory):
    if not shutil.which('openssl') or not shutil.which('ssh-keygen'):
        pytest.skip('OpenSSL and OpenSSH are required')
    path = tmp_path_factory.mktemp('provisioning-ca')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(path / 'ca.key'), '-out', str(path / 'ca.crt'),
                    '-days', '1', '-subj', '/CN=Provisioning test'],
                   check=True, capture_output=True)
    return (path / 'ca.crt').read_text()


class Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def script(tmp_path, monkeypatch, ca):
    home = tmp_path / 'home'
    home.mkdir(mode=0o700)
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.delenv('SUDO_USER', raising=False)
    data = {
        'format_version': 1, 'trusted_ca_certificate': ca,
        'cert_service_hostname': 'cert.example.org', 'cert_service_port': 31820,
        'ssh_ca_fingerprint_prefix': '0123456789abcdef',
        'namespace': 'sdv-test',
        'client_config_comments': {'device': 'Device comment.', 'tls_server_name': 'TLS comment.',
                                  'path_to_private_key': 'Private key comment.\nKeep it private.'},
        'accounts': {'alice': {'recommended_principal': 'admin', 'roles': {
            principal: {'profile': 'full' if principal == 'admin' else 'office',
                        'hosts': {'neoguul': {'hostname': 'ssh.example.org', 'port': 22}},
                        'default_validity_sec': 600, 'max_validity_sec': 3600}
            for principal in ('admin', 'office')}}},
        'admin_name': 'Admin', 'admin_email': 'admin@example.org',
        'client_instructions': 'Send :AUTH_PUBLIC_KEY: from :HOME: (:USER:/:HOST:)',
    }
    module = types.ModuleType('standalone_provisioning')
    rendered = read_resource('provisioning_script.py.in').replace('__PROVISIONING_JSON__', repr(json.dumps(data)))
    exec(compile(rendered, '<generated>', 'exec'), module.__dict__)
    monkeypatch.setattr(module.sys, 'stdin', Terminal())
    # Only TEST keys are generated with empty passphrases to avoid a terminal.
    # Production code must pass no -N option and leave the choice to the user.
    real_run = subprocess.run
    def run(command, **kwargs):
        # OpenSSH expands ~ from passwd, even when pytest overrides HOME.
        if command[:2] == ['ssh', '-G']:
            command = list(command)
            if '-F' in command:
                index = command.index('-F') + 1
                source = Path(command[index])
            else:
                index = 3
                source = home / '.ssh/config'
                command[2:2] = ['-F', str(source)]
            isolated = tmp_path / 'effective-ssh-config'
            isolated.write_text(source.read_text().replace('~/.ssh/', str(home / '.ssh') + '/'))
            command[index] = str(isolated)
        if '-t' in command:
            assert '-N' not in command
            return real_run([*command, '-N', ''], **kwargs)
        return real_run(command, **kwargs)
    monkeypatch.setattr(module.subprocess, 'run', run)
    return module, home


def args(*extra):
    return ['--account', 'alice', '--device', 'notebook', *extra]


def auth(home):
    return home / '.ssh/id_ed25519_alice_notebook_perm_sdv_org_cert'


def ca_path(home, hostname='cert.example.org'):
    return home / '.sdv_org_cert' / f'root-ca-{hostname}.crt'


def signer_id(hostname='cert.example.org', fingerprint='0123456789abcdef'):
    return f'{hostname}_{fingerprint}'


def client_config_path(home, hostname='cert.example.org', fingerprint='0123456789abcdef'):
    return home / '.sdv_org_cert' / f'config_signed_by_{signer_id(hostname, fingerprint)}.toml'


def ssh_config_path(home, hostname='cert.example.org', fingerprint='0123456789abcdef'):
    return home / '.ssh/config.d' / f'sdv-org-cert-via_{signer_id(hostname, fingerprint)}.conf'


def host_alias(symbol='neoguul', hostname='cert.example.org', fingerprint='0123456789abcdef'):
    return symbol


def test_first_run_and_idempotent_repeat(script, capsys):
    module, home = script
    assert module.main(args()) == 0
    files = sorted(path for path in home.rglob('*') if path.is_file())
    assert len(files) == 9  # state, CA, configs and two key pairs.
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in files}
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in files)
    assert (home / '.ssh').stat().st_mode & 0o777 == 0o700
    assert (home / '.ssh/config.d').stat().st_mode & 0o777 == 0o700
    assert (home / '.sdv_org_cert').stat().st_mode & 0o777 == 0o700
    result = capsys.readouterr()
    assert f'{auth(home)}.pub' in result.out
    assert 'Created directory:' in result.out
    from sdv.org.cert.client.config import config as client_config
    installed_config = client_config.from_toml(str(client_config_path(home)))
    assert installed_config.account == 'alice'
    assert installed_config.device == 'notebook'
    assert installed_config.default_principal == 'admin'
    assert installed_config.path_to_root_certificate == str(ca_path(home))
    expected_certificate = str(
        home / '.ssh/id_ed25519_alice_notebook_admin_via_cert.example.org_0123456789abcdef-cert.pub')
    assert installed_config.principals['admin'].path_to_certificate == expected_certificate
    assert ca_path(home).read_text() == module.provisioning_data['trusted_ca_certificate']
    assert set(installed_config.principals) == {'admin'}
    assert installed_config.namespace == 'sdv-test'
    assert installed_config.hosts['neoguul'].hostname == 'ssh.example.org'
    rendered_config = client_config_path(home).read_text()
    assert '# Device comment.\ndevice = "notebook"' in rendered_config
    assert '# TLS comment.\ntls_server_name = "cert.example.org"' in rendered_config
    assert '# Private key comment.\n# Keep it private.\npath_to_private_key = ' in rendered_config
    ssh_config = (home / '.ssh/config').read_text()
    generated_ssh = ssh_config_path(home).read_text()
    assert ssh_config.startswith(f'Include ~/.ssh/config.d/{ssh_config_path(home).name}\n')
    assert generated_ssh.startswith('# managed by sdv-org-cert-provisioning v1\n')
    assert f'Host {host_alias()}\n' in generated_ssh
    assert 'IdentityFile "' + str(home / '.ssh/id_ed25519_alice_notebook_admin') + '"' in generated_ssh
    assert 'CertificateFile "' + expected_certificate + '"' in generated_ssh
    if shutil.which('ssh'):
        effective = subprocess.run(['ssh', '-G', '-F', str(home / '.ssh/config'), host_alias()],
                                   check=True, capture_output=True, text=True).stdout
        assert 'hostname ssh.example.org\n' in effective
        assert 'port 22\n' in effective
        assert 'user alice\n' in effective
        assert 'identityfile ' + str(home / '.ssh/id_ed25519_alice_notebook_admin') + '\n' in effective
        assert 'certificatefile ' + expected_certificate + '\n' in effective
    assert module.main(args()) == 0
    assert {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in files} == before
    result = capsys.readouterr()
    assert 'Changes completed:' in result.out
    assert '* None' in result.out
    assert 'Unchanged:' in result.out


def test_keygen_instructions_precede_each_new_key(script, monkeypatch, capsys):
    module, _ = script
    module.provisioning_data['client_instructions_keygen'] = 'Passphrase for :USER: on :HOST:'
    message = 'Passphrase for alice on notebook'
    run = module.subprocess.run
    prompts = []

    def observe(command, **kwargs):
        if '-t' in command:
            assert message in capsys.readouterr().out
            prompts.append(command)
        return run(command, **kwargs)

    monkeypatch.setattr(module.subprocess, 'run', observe)
    assert module.main(args('--dry-run')) == 0
    assert message not in capsys.readouterr().out
    assert module.main(args()) == 0
    assert len(prompts) == 2
    assert module.main(args()) == 0
    assert message not in capsys.readouterr().out
    assert len(prompts) == 2


def test_dry_run_writes_nothing(script, capsys):
    module, home = script
    assert module.main(args('--dry-run')) == 0
    assert list(home.iterdir()) == []
    assert 'Planned changes (dry run)' in capsys.readouterr().out


def test_saved_identity_and_additional_role(script, monkeypatch):
    module, home = script
    assert module.main(args()) == 0
    before = auth(home).read_bytes()
    monkeypatch.setattr(module.socket, 'gethostname', lambda: 'new-host')
    monkeypatch.setattr(module.getpass, 'getuser', lambda: 'different-local-user')
    assert module.main(['--principal', 'office']) == 0
    assert auth(home).read_bytes() == before
    assert (home / '.ssh/id_ed25519_alice_notebook_office').exists()
    from sdv.org.cert.client.config import config as client_config
    installed_config = client_config.from_toml(str(client_config_path(home)))
    assert set(installed_config.principals) == {'admin', 'office'}
    assert installed_config.default_principal == 'admin'
    generated_ssh = ssh_config_path(home).read_text()
    assert f'Host {host_alias()}\n' in generated_ssh
    assert f'Host {host_alias("neoguul-office")}\n' in generated_ssh
    if shutil.which('ssh'):
        effective = subprocess.run(['ssh', '-G', '-F', str(home / '.ssh/config'),
                                    host_alias('neoguul-office')],
                                   check=True, capture_output=True, text=True).stdout
        assert 'hostname ssh.example.org\n' in effective
        assert 'identityfile ' + str(home / '.ssh/id_ed25519_alice_notebook_office') + '\n' in effective
    assert module.main(['--device', 'changed']) == 1
    assert not list((home / '.ssh').glob('*changed*'))


@pytest.mark.parametrize('arguments', [args('--principal', 'unknown'), ['--account', 'unknown'],
                                      args('--device', '../evil')])
def test_invalid_selection_writes_nothing(script, arguments):
    module, home = script
    assert module.main(arguments) == 1
    assert list(home.iterdir()) == []


def test_unattended_key_generation_refused(script, monkeypatch):
    module, home = script
    monkeypatch.setattr(module.sys, 'stdin', io.StringIO())
    assert module.main(args()) == 1
    assert list(home.iterdir()) == []


def test_cancelled_key_generation_reports_partial_state_and_can_resume(script, monkeypatch, capsys):
    module, home = script
    run = module.subprocess.run
    monkeypatch.setattr(module.subprocess, 'run', lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1)
                        if '-t' in cmd else run(cmd, **kw))
    assert module.main(args()) == 1
    assert (home / '.sdv_org_cert/provisioning-state.json').exists()
    # P5 precreates the SSH config directory as part of the planned layout,
    # but a failed key generation must not publish any keys or SSH config.
    assert list((home / '.ssh/config.d').iterdir()) == []
    assert not (home / '.ssh/id_ed25519_alice_notebook_perm_sdv_org_cert').exists()
    assert not ca_path(home).exists()
    output = capsys.readouterr()
    assert 'Created:' in output.out
    assert 'cancelled or failed' in output.err
    assert 'Send ' not in output.out
    monkeypatch.setattr(module.subprocess, 'run', run)
    assert module.main(args()) == 0


@pytest.mark.parametrize('problem', ['incomplete', 'mismatch', 'symlink', 'hardlink', 'permissions'])
def test_bad_existing_pair_preserved(script, problem):
    module, home = script
    assert module.main(args()) == 0
    private = auth(home)
    public = Path(str(private) + '.pub')
    if problem == 'incomplete':
        public.unlink()
    elif problem == 'mismatch':
        public.write_bytes((home / '.ssh/id_ed25519_alice_notebook_admin.pub').read_bytes())
    elif problem == 'symlink':
        public.unlink()
        public.symlink_to(home / '.ssh/id_ed25519_alice_notebook_admin.pub')
    elif problem == 'hardlink':
        os.link(private, home / 'hardlink')
    else:
        private.chmod(0o644)
    before = private.read_bytes()
    assert module.main(args()) == 1
    assert private.read_bytes() == before


@pytest.mark.parametrize('name', ['.ssh', '.sdv_org_cert'])
def test_symlink_directory_rejected(script, tmp_path, name):
    module, home = script
    outside = tmp_path / 'outside'
    outside.mkdir()
    (home / name).symlink_to(outside, target_is_directory=True)
    assert module.main(args()) == 1
    assert list(outside.iterdir()) == []


def test_directory_permission_change_reported(script, capsys):
    module, home = script
    (home / '.ssh').mkdir(mode=0o755)
    assert module.main(args()) == 0
    assert 'Modified permissions to 0700' in capsys.readouterr().out


def test_ca_change_requires_confirmation(script, monkeypatch):
    module, home = script
    assert module.main(args()) == 0
    target = ca_path(home)
    previous = target.read_bytes()
    module.provisioning_data['trusted_ca_certificate'] += '\n'
    monkeypatch.setattr(module.sys, 'stdin', io.StringIO())
    assert module.main(args()) == 1
    assert target.read_bytes() == previous
    assert module.main(args('--dry-run')) == 0
    assert target.read_bytes() == previous
    monkeypatch.setattr(module.sys, 'stdin', Terminal('no\n'))
    assert module.main(args()) == 1
    assert target.read_bytes() == previous
    monkeypatch.setattr(module.sys, 'stdin', Terminal('yes\n'))
    assert module.main(args()) == 0
    assert target.read_bytes() == previous + b'\n'


def test_invalid_ca_has_no_side_effects(script):
    module, home = script
    module.provisioning_data['trusted_ca_certificate'] = 'not a certificate'
    assert module.main(args()) == 1
    assert list(home.iterdir()) == []


def test_file_changed_after_preflight_is_not_replaced(script):
    module, home = script
    install = module.Installation(home, False)
    parsed = types.SimpleNamespace(account='alice', device='notebook', principal=None)
    module.prepare(parsed, install)
    (home / '.ssh').mkdir(mode=0o700)
    with pytest.raises(module.SetupError, match='changed after preflight'):
        install.apply()
    assert not (home / '.sdv_org_cert').exists()


def test_missing_keygen_is_preflight_error(script, monkeypatch):
    module, home = script
    monkeypatch.setattr(module.shutil, 'which', lambda name: None)
    assert module.main(args()) == 1
    assert list(home.iterdir()) == []


def test_sudo_is_rejected(script, monkeypatch):
    module, home = script
    monkeypatch.setenv('SUDO_USER', 'alice')
    assert module.main(args()) == 1
    assert list(home.iterdir()) == []


@pytest.mark.parametrize('content', ['not JSON', '{}',
                                    '{"format_version":true,"account":"alice","device":"notebook"}'])
def test_foreign_or_invalid_state_is_preserved(script, content):
    module, home = script
    (home / '.sdv_org_cert').mkdir(mode=0o700)
    state = home / '.sdv_org_cert/provisioning-state.json'
    state.write_text(content)
    state.chmod(0o600)
    assert module.main(args()) == 1
    assert state.read_text() == content
    assert not (home / '.ssh').exists()


def test_foreign_file_in_place_of_directory(script):
    module, home = script
    (home / '.ssh').write_text('keep this file')
    (home / '.ssh').chmod(0o600)
    assert module.main(args()) == 1
    assert (home / '.ssh').read_text() == 'keep this file'
    assert not (home / '.sdv_org_cert').exists()


def test_ca_symlink_preserved(script, tmp_path):
    module, home = script
    (home / '.sdv_org_cert').mkdir(mode=0o700)
    outside = tmp_path / 'outside-ca'
    outside.write_text('keep')
    ca_path(home).symlink_to(outside)
    assert module.main(args()) == 1
    assert outside.read_text() == 'keep'
    assert not (home / '.ssh').exists()


def test_service_hostnames_keep_separate_ca_files_and_saved_configs(script):
    module, home = script
    assert module.main(args()) == 0
    first_ca = ca_path(home)
    first_client_config = client_config_path(home)
    first_ssh_config = ssh_config_path(home)

    module.provisioning_data['cert_service_hostname'] = 'cert.neoguul.example.org'
    for role in module.provisioning_data['accounts']['alice']['roles'].values():
        role['hosts'] = {'gilgamesh': {'hostname': 'host2.example.org', 'port': 22}}
    assert module.main(args()) == 0

    second_ca = ca_path(home, 'cert.neoguul.example.org')
    second_client_config = client_config_path(home, 'cert.neoguul.example.org')
    second_ssh_config = ssh_config_path(home, 'cert.neoguul.example.org')
    assert first_ca.exists() and second_ca.exists()
    assert first_client_config.exists() and second_client_config.exists()
    assert first_ssh_config.exists() and second_ssh_config.exists()
    assert f'path_to_root_certificate = "{first_ca}"' in first_client_config.read_text()
    assert f'path_to_root_certificate = "{second_ca}"' in second_client_config.read_text()
    assert 'admin_via_cert.example.org_0123456789abcdef-cert.pub' in first_client_config.read_text()
    assert 'admin_via_cert.neoguul.example.org_0123456789abcdef-cert.pub' in second_client_config.read_text()
    ssh_config = (home / '.ssh/config').read_text()
    assert f'Include ~/.ssh/config.d/{first_ssh_config.name}\n' in ssh_config
    assert f'Include ~/.ssh/config.d/{second_ssh_config.name}\n' in ssh_config
    assert f'Host {host_alias()}\n' in first_ssh_config.read_text()
    assert 'Host gilgamesh\n' in second_ssh_config.read_text()


def test_interruption_reports_completed_changes(script, monkeypatch, capsys):
    module, home = script
    run = module.subprocess.run
    def interrupt(cmd, **kwargs):
        if '-t' in cmd:
            raise KeyboardInterrupt()
        return run(cmd, **kwargs)
    monkeypatch.setattr(module.subprocess, 'run', interrupt)
    assert module.main(args()) == 1
    result = capsys.readouterr()
    assert 'interrupted' in result.err
    assert str(home / '.sdv_org_cert/provisioning-state.json') in result.out
    assert list((home / '.ssh/config.d').iterdir()) == []
    assert not (home / '.ssh/id_ed25519_alice_notebook_perm_sdv_org_cert').exists()


def test_generated_cli_without_site_packages(script, tmp_path):
    import sys
    module, home = script
    rendered = read_resource('provisioning_script.py.in').replace(
        '__PROVISIONING_JSON__', repr(json.dumps(module.provisioning_data)))
    path = tmp_path / 'setup.py'
    path.write_text(rendered)
    result = subprocess.run([sys.executable, '-I', '-S', str(path), *args('--dry-run')],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert 'Planned changes (dry run)' in result.stdout
    assert str(auth(home)) in result.stdout
    assert list(home.iterdir()) == []


def test_old_provisioning_state_migrates_and_keeps_existing_principal(script):
    module, home = script
    assert module.main(args()) == 0
    state = home / '.sdv_org_cert/provisioning-state.json'
    state.write_text(json.dumps({'format_version': 1, 'account': 'alice', 'device': 'notebook'}))
    state.chmod(0o600)
    assert module.main(['--principal', 'office']) == 0
    from sdv.org.cert.client.config import config as client_config
    cfg = client_config.from_toml(str(client_config_path(home)))
    assert cfg.default_principal == 'admin'
    assert set(cfg.principals) == {'admin', 'office'}
    migrated = json.loads(state.read_text())
    assert migrated == {'format_version': 2, 'account': 'alice', 'device': 'notebook',
                        'principals': ['admin', 'office'], 'default_principal': 'admin'}


def test_manual_config_is_never_overwritten(script):
    module, home = script
    client_dir = home / '.sdv_org_cert'
    client_dir.mkdir(mode=0o700)
    config_path = client_config_path(home)
    config_path.write_text('format_version = 1\n# manually maintained\n')
    config_path.chmod(0o600)
    original = config_path.read_bytes()
    assert module.main(args('--dry-run')) == 1
    assert config_path.read_bytes() == original
    assert not (home / '.ssh').exists()


@pytest.mark.parametrize('config_text', [
    'Host neoguul\n    User mallory\n',
    'Host *\n    IdentityFile ~/.ssh/other-key\n',
])
def test_ssh_alias_conflict_is_reported_before_writes(script, config_text, capsys):
    module, home = script
    ssh = home / '.ssh'
    ssh.mkdir(mode=0o700)
    config = ssh / 'config'
    config.write_text(config_text)
    config.chmod(0o600)
    assert module.main(args('--dry-run')) == 1
    assert config.read_text() == config_text
    assert not (ssh / 'config.d').exists()
    assert not (home / '.sdv_org_cert').exists()
    assert 'SSH config conflict' in capsys.readouterr().err


def test_nested_include_adds_identity(script, capsys):
    module, home = script
    ssh = home / '.ssh'
    ssh.mkdir(mode=0o700)
    nested = home / 'extra-options'
    nested.write_text('Host *\n IdentityFile=~/.ssh/unexpected\n')
    nested.chmod(0o600)
    (ssh / 'config').write_text(f'Include "{nested}"\n')
    (ssh / "config").chmod(0o600)
    assert module.main(args('--dry-run')) == 1
    assert 'identityfile' in capsys.readouterr().err
    assert not (home / '.sdv_org_cert').exists()


def test_existing_config_directory_permissions(script):
    module, home = script
    directory = home / '.ssh/config.d'
    (home / '.ssh').mkdir(mode=0o700)
    directory.mkdir()
    directory.chmod(0o755)
    assert module.main(args()) == 0
    assert directory.stat().st_mode & 0o777 == 0o700


def test_include_inside_host_block_is_rejected(script, capsys):
    module, home = script
    ssh = home / '.ssh'
    ssh.mkdir(mode=0o700)
    config = ssh / 'config'
    config.write_text(f'Host other\nInclude ~/.ssh/config.d/{ssh_config_path(home).name}\n')
    config.chmod(0o600)
    assert module.main(args('--dry-run')) == 1
    assert 'inside a Host/Match block' in capsys.readouterr().err
    assert not (ssh / 'config.d').exists()


def test_existing_global_explicit_include_is_reused(script):
    module, home = script
    ssh = home / '.ssh'
    ssh.mkdir(mode=0o700)
    config = ssh / 'config'
    original = (f'Include ~/.ssh/config.d/{ssh_config_path(home).name}\n\n'
                'Host other\n    ServerAliveInterval 20\n')
    config.write_text(original)
    config.chmod(0o600)
    assert module.main(args('--dry-run')) == 0
    assert config.read_text() == original
