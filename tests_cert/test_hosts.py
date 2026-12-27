import json

import pytest

from sdv.org.cert.common.exceptions import (
    error_expect_hostname,
    error_expect_str_value,
    error_integer_out_of_bounds,
    error_missing_node_in_config,
    error_type_mismatch_in_config,
    error_unknown_node_in_config,
)
from sdv.org.cert.common.validation import validate_hostname
from sdv.org.cert.server.hosts import host_config


@pytest.mark.parametrize('hostname', [
    'localhost', 'neoguul', 'abc123.dyndns.org', 'Example.COM.',
    'xn--bro-hoa.example', '123.example', 'a-b',
    '127.0.0.1', '::1', '2001:db8::1', '::ffff:192.0.2.1',
    'a' * 63 + '.example', '.'.join(['a' * 63] * 3 + ['a' * 61]),
])
def test_hostname_roundtrip(tmp_path, hostname):
    assert validate_hostname(hostname) == hostname
    path = tmp_path / 'hosts.toml'
    path.write_text(f'[hosts.neoguul]\nhostname = {json.dumps(hostname)}\nport = 22\n')
    entry = host_config.from_toml(str(path)).host_entries['neoguul']
    assert (entry.hostname, entry.port) == (hostname, 22)


@pytest.mark.parametrize('hostname', [
    '', '.', '..', 'a..b', '.example', 'example..', '-host', 'host-',
    'a' * 64, '.'.join(['a' * 63] * 4),
    ' localhost', 'localhost ', 'host name', 'host\tname',
    'localhost\nProxyCommand evil', 'host\rname', 'host\x00', 'host\x7f',
    'host_name', 'büro.example', 'host#comment', '"host"',
    'ssh://host', 'user@host', 'host:22', '[::1]', '[::1]:22',
    '%h', 'fe80::1%eth0', '2001:db8:::1', '256.0.0.1', '01.2.3.4',
])
def test_invalid_hostname(hostname):
    with pytest.raises(error_expect_hostname):
        validate_hostname(hostname)


@pytest.mark.parametrize('value', [None, 42, True, [], {}])
def test_hostname_requires_string(value):
    with pytest.raises(error_expect_str_value):
        validate_hostname(value)


@pytest.mark.parametrize('fields,error', [
    ('hostname = "%h"\nport = 22', error_expect_hostname),
    ('hostname = "localhost"\nport = 0', error_integer_out_of_bounds),
    ('hostname = "localhost"\nport = 65536', error_integer_out_of_bounds),
    ('hostname = "localhost"\nport = true', error_type_mismatch_in_config),
    ('hostname = "localhost"\nport = "22"', error_type_mismatch_in_config),
    ('hostname = 123\nport = 22', error_type_mismatch_in_config),
    ('hostname = "localhost"', error_missing_node_in_config),
    ('port = 22', error_missing_node_in_config),
    ('hostname = "localhost"\nport = 22\nporrt = 23', error_unknown_node_in_config),
])
def test_invalid_host_config(tmp_path, fields, error):
    path = tmp_path / 'hosts.toml'
    path.write_text('[hosts.neoguul]\n' + fields + '\n')
    with pytest.raises(error):
        host_config.from_toml(str(path))


@pytest.mark.parametrize('port', [1, 65535])
def test_port_boundaries(tmp_path, port):
    path = tmp_path / 'hosts.toml'
    path.write_text(f'[hosts.neoguul]\nhostname = "localhost"\nport = {port}\n')
    assert host_config.from_toml(str(path)).host_entries['neoguul'].port == port
