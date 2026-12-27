import base64
import dataclasses
import hashlib
import json
from datetime import datetime, timezone

import pytest

from sdv.org.cert.common.types import host_entry
from sdv.org.cert.server.config import provisioning_config
from sdv.org.cert.server.hosts import host_config
from sdv.org.cert.server.profiles import account_entry, profile, profile_config
from sdv.org.cert.tools.provisioning_data import build_provisioning_snapshot, error_provisioning_data

SSH_CA_PUBLIC_KEY = (
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKvvR4WWPF3FbcLZkiai363+3w8CMYd0Fo5/G+L3Zqow ca@test\n'
)


@pytest.fixture
def inputs():
    cfg = provisioning_config('/SECRET/ca', '/SECRET/profiles', '/SECRET/hosts',
                              '/SECRET/instructions', 'cert.example.org', 31820,
                              'Admin', 'admin@example.org', 'sdv-cert')
    profiles = {
        'full': profile('full', frozenset({'alice'}), frozenset({'admin'}),
                        frozenset({'neoguul'}), 43200, ('permit-pty',), 'SECRET COMMAND'),
        'limited': profile('limited', frozenset({'*'}), frozenset({'office'}),
                           frozenset({'*'}), 600, (), ''),
    }
    accounts = {
        'alice': account_entry(frozenset({'admin', 'office'}), 'admin'),
        'disabled': account_entry(frozenset(), None),
    }
    return cfg, profile_config(profiles, accounts), host_config({
        'neoguul': host_entry('ssh.example.org', 2222),
        'local': host_entry('localhost', 22),
    })


def build(inputs):
    return build_provisioning_snapshot(*inputs, 'PUBLIC CA', 'Instructions',
                                       generated_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
                                       ssh_ca_public_key=SSH_CA_PUBLIC_KEY)


def test_public_snapshot_and_role_resolution(inputs):
    snapshot = build(inputs)
    data = json.loads(snapshot.to_json())
    assert data['format_version'] == 1
    assert data['generated_at'] == '2026-12-26T00:00:00+00:00'
    assert data['namespace'] == 'sdv-cert'
    assert data['trusted_ca_certificate'] == 'PUBLIC CA'
    assert list(data['accounts']) == ['alice']
    alice = data['accounts']['alice']
    assert alice['recommended_principal'] == 'admin'
    assert alice['roles']['admin'] == {
        'profile': 'full', 'hosts': {'neoguul': {'hostname': 'ssh.example.org', 'port': 2222}},
        'default_validity_sec': 43200, 'max_validity_sec': 43200,
    }
    assert set(alice['roles']['office']['hosts']) == {'local', 'neoguul'}
    assert alice['roles']['office']['default_validity_sec'] == 600
    assert data['cert_service_hostname'] == 'cert.example.org'
    assert data['cert_service_port'] == 31820
    assert data['ssh_ca_fingerprint_prefix'] == hashlib.sha256(
        base64.b64decode(SSH_CA_PUBLIC_KEY.split()[1])).hexdigest()[:16]
    assert len(data['ssh_ca_fingerprint_prefix']) == 16
    assert 'SECRET' not in snapshot.to_json()
    assert 'allowed_signers' not in snapshot.to_json()
    assert 'nonce' not in snapshot.to_json()


@pytest.mark.parametrize('changes', [
    {'allowed_accounts': frozenset({'bob'})}, {'allowed_hosts': frozenset()},
])
def test_unusable_optional_role_is_omitted(inputs, changes):
    policy = inputs[1]
    policy.profiles['limited'] = dataclasses.replace(policy.profiles['limited'], **changes)
    assert set(build(inputs).accounts['alice'].roles) == {'admin'}


@pytest.mark.parametrize('changes', [
    {'allowed_accounts': frozenset({'bob'})}, {'allowed_hosts': frozenset()},
])
def test_unusable_recommendation_is_an_error(inputs, changes):
    policy = inputs[1]
    policy.profiles['full'] = dataclasses.replace(policy.profiles['full'], **changes)
    with pytest.raises(error_provisioning_data, match="alice.*admin.*not usable"):
        build(inputs)


@pytest.mark.parametrize('allowed_hosts', [frozenset({'typo'}), frozenset({'*', 'typo'})])
def test_unknown_host_fails_even_with_wildcard(inputs, allowed_hosts):
    policy = inputs[1]
    policy.profiles['limited'] = dataclasses.replace(policy.profiles['limited'], allowed_hosts=allowed_hosts)
    with pytest.raises(error_provisioning_data, match='limited.*typo'):
        build(inputs)


def test_empty_host_inventory_with_wildcard(inputs):
    inputs[1].profiles['full'] = dataclasses.replace(inputs[1].profiles['full'], allowed_hosts=frozenset({'*'}))
    inputs[2].host_entries.clear()
    with pytest.raises(error_provisioning_data, match='not usable'):
        build(inputs)


def test_account_cannot_inherit_unlisted_roles(inputs):
    inputs[1].accounts['alice'] = account_entry(frozenset({'admin'}), 'admin')
    assert set(build(inputs).accounts['alice'].roles) == {'admin'}


def test_stable_json_with_special_text(inputs):
    cfg = dataclasses.replace(inputs[0], admin_name='"\\\nÜ __PROVISIONING_JSON__')
    snapshot = build((cfg, *inputs[1:]))
    assert json.loads(snapshot.to_json())['admin_name'] == cfg.admin_name
    assert snapshot.to_json() == build((cfg, *inputs[1:])).to_json()


def test_timestamp_requires_timezone(inputs):
    with pytest.raises(error_provisioning_data, match='timezone'):
        build_provisioning_snapshot(*inputs, 'CA', '', generated_at=datetime(2026, 12, 26),
                                    ssh_ca_public_key=SSH_CA_PUBLIC_KEY)
