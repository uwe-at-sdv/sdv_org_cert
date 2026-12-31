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
recommended_principal = "admin"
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
    req = request_gen_certificate(account, 'full', 'unused', principal, 60)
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
    ('max_validity_sec', 30, request()),
])
def test_account_permission_does_not_override_profile(tmp_path, field, value, req):
    policy = load(tmp_path)
    policy.profiles['full'] = dataclasses.replace(policy.profiles['full'], **{field: value})
    with pytest.raises(error_base):
        policy.authorize(req)


def test_profile_account_wildcard_does_not_override_account_rights(tmp_path):
    policy = load(tmp_path)
    policy.profiles['full'] = dataclasses.replace(policy.profiles['full'],
        allowed_accounts=frozenset({'*'}))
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


def test_principal_can_belong_to_only_one_profile(tmp_path):
    from sdv.org.cert.common.exceptions import error_invalid_profile_config
    duplicate = PROFILE.replace('profiles.full', 'profiles.other')
    with pytest.raises(error_invalid_profile_config) as caught:
        load(tmp_path, profile=PROFILE + duplicate)
    message = str(caught.value)
    for text in ('profiles.toml', 'admin', 'full', 'other'):
        assert text in message


@pytest.mark.parametrize('principals', ['[]', '["*"]', '["admin", "*"]', '["bad name"]'])
def test_empty_wildcard_or_invalid_profile_principals_rejected(tmp_path, principals):
    profile = PROFILE.replace('allowed_principals = ["admin", "office"]',
                              'allowed_principals = ' + principals)
    with pytest.raises(error_base):
        load(tmp_path, profile=profile)


def test_account_reference_to_undefined_principal_rejected(tmp_path):
    from sdv.org.cert.common.exceptions import error_invalid_profile_config
    accounts = ACCOUNTS.replace('["admin", "office"]', '["admin", "missing"]')
    with pytest.raises(error_invalid_profile_config) as caught:
        load(tmp_path, accounts=accounts)
    assert 'accounts.uwe.allowed_principals' in str(caught.value)
    assert 'missing' in str(caught.value)


def test_account_can_use_principals_from_different_profiles(tmp_path):
    admin = PROFILE.replace('["admin", "office"]', '["admin"]')
    office = PROFILE.replace('profiles.full', 'profiles.office').replace('["admin", "office"]', '["office"]')
    policy = load(tmp_path, profile=admin + office)
    policy.authorize(request('uwe', 'admin'))
    policy.authorize(request('uwe', 'office', profile='office'))
    with pytest.raises(error_unauthorized):
        policy.authorize(request('uwe', 'office'))
    assert policy.accounts['empty'].allowed_principals == frozenset()
    assert policy.accounts['empty'].recommended_principal is None


def test_profile_may_have_multiple_principals(tmp_path):
    policy = load(tmp_path)
    assert policy.profiles['full'].allowed_principals == frozenset({'admin', 'office'})
    policy.authorize(request('uwe', 'admin'))
    policy.authorize(request('uwe', 'office'))


def test_cross_reference_checks_do_not_depend_on_toml_order(tmp_path):
    path = tmp_path / 'profiles.toml'
    path.write_text(PROFILE + ACCOUNTS)
    policy = profiles.profile_config.from_toml(str(path))
    policy.authorize(request())


def test_duplicate_assignment_does_not_replace_loaded_policy(tmp_path, monkeypatch):
    policy = load(tmp_path)
    monkeypatch.setattr(profiles, 'the_profile_config', policy)
    path = tmp_path / 'profiles.toml'
    path.write_text(ACCOUNTS + PROFILE + PROFILE.replace('profiles.full', 'profiles.other'))
    with pytest.raises(error_base):
        profiles.load_profile_config(str(path))
    assert profiles.get_profile_config() is policy


@pytest.mark.parametrize('allowed,recommended,expected', [
    ('["admin"]', '', 'admin'),
    ('["admin"]', 'recommended_principal="admin"', 'admin'),
    ('["admin", "office"]', 'recommended_principal="office"', 'office'),
    ('["office", "admin"]', 'recommended_principal="admin"', 'admin'),
    ('[]', '', None),
])
def test_recommended_principal_defaults_and_explicit_choice(tmp_path, allowed, recommended, expected):
    policy = load(tmp_path, f'[accounts.uwe]\nallowed_principals={allowed}\n{recommended}\n')
    entry = policy.accounts['uwe']
    assert isinstance(entry, profiles.account_entry)
    assert isinstance(entry.allowed_principals, frozenset)
    assert entry.recommended_principal == expected
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.recommended_principal = 'changed'


@pytest.mark.parametrize('allowed,recommended', [
    ('["admin", "office"]', ''),
    ('["admin", "office"]', 'recommended_principal=""'),
    ('["admin"]', 'recommended_principal="office"'),
    ('[]', 'recommended_principal="admin"'),
    ('[]', 'recommended_principal=""'),
    ('["admin"]', 'recommended_principal=true'),
    ('["admin"]', 'recommended_principal=1'),
    ('["admin"]', 'recommended_principal=["admin"]'),
    ('["admin"]', 'recommended_principal="*"'),
])
def test_invalid_recommended_principal(tmp_path, allowed, recommended):
    with pytest.raises(error_base):
        load(tmp_path, f'[accounts.uwe]\nallowed_principals={allowed}\n{recommended}\n')


def test_recommendation_does_not_limit_other_allowed_roles(tmp_path):
    policy = load(tmp_path)
    assert policy.accounts['uwe'].recommended_principal == 'admin'
    policy.authorize(request('uwe', 'office'))


def test_missing_recommendation_reports_account_and_file(tmp_path):
    accounts = ACCOUNTS.replace('recommended_principal = "admin"', '')
    with pytest.raises(error_base) as caught:
        load(tmp_path, accounts)
    assert 'accounts.uwe.recommended_principal' in str(caught.value)
    assert 'profiles.toml' in str(caught.value)


def test_provisioning_uses_explicit_and_implicit_recommendations(tmp_path):
    from sdv.org.cert.tools.gen_provisioning_script import build_recommended_principals
    policy = load(tmp_path, ACCOUNTS.replace('recommended_principal = "admin"', 'recommended_principal = "office"'))
    assert build_recommended_principals(policy) == {
        'uwe': 'office', 'chris': 'admin', 'heike': 'office',
    }


@pytest.mark.parametrize('location', ['account', 'profile'])
def test_perm_sdv_org_cert_principal_is_reserved(tmp_path, location):
    from sdv.org.cert.common.exceptions import error_invalid_profile_config
    accounts = '[accounts.uwe]\nallowed_principals = ["perm_sdv_org_cert"]\n' if location == 'account' else '[accounts]\n'
    profile = PROFILE.replace('["admin"]', '["perm_sdv_org_cert"]')
    profile = profile.replace('["admin", "office"]', '["perm_sdv_org_cert"]')
    with pytest.raises(error_invalid_profile_config, match="perm.*reserved for authentication keys"):
        load(tmp_path, accounts=accounts, profile=profile)


@pytest.mark.parametrize('hosts', [frozenset(), frozenset({'other'}), frozenset({'*'})])
def test_provisioning_host_hints_do_not_restrict_issuance(tmp_path, hosts):
    policy = load(tmp_path)
    policy.profiles['full'] = dataclasses.replace(policy.profiles['full'], allowed_hosts=hosts)
    assert policy.authorize(request()) is policy.profiles['full']
    with pytest.raises(error_unauthorized):
        policy.authorize(request(account='chris', principal='office'))
