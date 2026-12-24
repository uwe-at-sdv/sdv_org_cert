import dataclasses
from types import SimpleNamespace

import pytest

from sdv.org.cert.common.exceptions import error_base, error_unauthorized, error_no_such_profile
from sdv.org.cert.common.protocol import request_gen_certificate
from sdv.org.cert.server import profiles, sign


PROFILE = '''
[profiles.full]
allowed_accounts = ["uwe", "chris", "heike", "empty", "unknown"]
allowed_principals = ["admin", "office"]
allowed_hosts = ["neoguul"]
max_validity_sec = 600
force-command = ""
[profiles.full.extensions]
'''
ACCOUNTS = '''
[accounts.uwe]
allowed_principals = ["admin", "office"]
[accounts.chris]
allowed_principals = ["admin"]
[accounts.heike]
allowed_principals = ["office"]
[accounts.empty]
allowed_principals = []
'''


def load(tmp_path, accounts=ACCOUNTS, profile=PROFILE):
    path = tmp_path / 'profiles.toml'
    path.write_text(accounts + profile)
    return profiles.profile_config.from_toml(str(path))


def request(account='uwe', principal='admin', **changes):
    req = request_gen_certificate(account, 'neoguul', 'full', 'unused', principal, 60)
    return dataclasses.replace(req, **changes)


@pytest.mark.parametrize('account,principal,allowed', [
    ('uwe', 'admin', True), ('uwe', 'office', True),
    ('chris', 'admin', True), ('chris', 'office', False),
    ('heike', 'office', True), ('heike', 'admin', False),
    ('unknown', 'admin', False), ('empty', 'admin', False),
])
def test_account_and_profile_intersection(tmp_path, account, principal, allowed):
    policy = load(tmp_path)
    if allowed:
        assert policy.authorize(request(account, principal)) is policy.profiles['full']
    else:
        with pytest.raises(error_unauthorized):
            policy.authorize(request(account, principal))


@pytest.mark.parametrize('field,value,req', [
    ('allowed_accounts', frozenset({'chris'}), request()),
    ('allowed_principals', frozenset({'office'}), request()),
    ('allowed_hosts', frozenset({'other'}), request()),
    ('max_validity_sec', 30, request()),
])
def test_account_permission_does_not_override_profile(tmp_path, field, value, req):
    policy = load(tmp_path)
    policy.profiles['full'] = dataclasses.replace(policy.profiles['full'], **{field: value})
    with pytest.raises(error_base):
        policy.authorize(req)


def test_profile_wildcards_do_not_override_account_rights(tmp_path):
    policy = load(tmp_path)
    policy.profiles['full'] = dataclasses.replace(policy.profiles['full'],
        allowed_accounts=frozenset({'*'}), allowed_principals=frozenset({'*'}))
    policy.authorize(request('chris', 'admin'))
    for req in (request('chris', 'office'), request('unknown', 'admin')):
        with pytest.raises(error_unauthorized):
            policy.authorize(req)


def test_unknown_profile_rejected(tmp_path):
    with pytest.raises(error_no_such_profile):
        load(tmp_path).authorize(request(profile='missing'))


@pytest.mark.parametrize('accounts', [
    '', 'accounts = []\n', 'accounts = "uwe"\n',
    '[accounts]\nuwe = "admin"\n',
    '[accounts.uwe]\n',
    '[accounts.uwe]\nallowed_principals = "admin"\n',
    '[accounts.uwe]\nallowed_principals = [true]\n',
    '[accounts.uwe]\nallowed_principals = ["*"]\n',
    '[accounts.uwe]\nallowed_principals = ["admin,office"]\n',
    '[accounts.uwe]\nallowed_principals = [""]\n',
    '[accounts."*"]\nallowed_principals = ["admin"]\n',
    '[accounts.uwe]\nallowed_principals = ["admin"]\nallowed_principels = ["office"]\n',
    '[acounts.uwe]\nallowed_principals = ["admin"]\n',
])
def test_invalid_account_config_rejected(tmp_path, accounts):
    with pytest.raises(error_base):
        load(tmp_path, accounts)


def test_empty_accounts_table_denies_everyone(tmp_path):
    with pytest.raises(error_unauthorized):
        load(tmp_path, '[accounts]\n').authorize(request())


def test_denial_happens_before_key_checks_or_processes(tmp_path, monkeypatch):
    policy = load(tmp_path)
    monkeypatch.setattr(sign, 'get_profile_config', lambda: policy)
    def forbidden(*args, **kwargs):
        pytest.fail('unauthorized request reached key validation or ssh-keygen')
    monkeypatch.setattr(request_gen_certificate, 'validate', forbidden)
    monkeypatch.setattr(sign.subprocess, 'run', forbidden)
    with pytest.raises(error_unauthorized):
        sign.sign(request('chris', 'office'))


def test_load_failure_preserves_previous_policy(tmp_path, monkeypatch):
    policy = load(tmp_path)
    monkeypatch.setattr(profiles, 'the_profile_config', policy)
    path = tmp_path / 'profiles.toml'
    path.write_text(PROFILE)
    with pytest.raises(error_base):
        profiles.load_profile_config(str(path))
    assert profiles.get_profile_config() is policy
