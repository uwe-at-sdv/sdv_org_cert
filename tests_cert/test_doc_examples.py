"""Load the exact files included in the public configuration guide."""
from pathlib import Path
from shutil import copyfile

from sdv.org.cert.server.config import config, provisioning_config
from sdv.org.cert.server.hosts import host_config
from sdv.org.cert.server.profiles import profile_config


def test_documented_configuration(tmp_path):
	examples = Path(__file__).resolve().parents[1] / 'doc/examples'
	# The checkout may be group-writable. Use the same checked loaders as
	# the service, with private temporary paths and no live certificates.
	for name in ('config.toml', 'hosts.toml', 'profiles.toml'):
		copyfile(examples / name, tmp_path / name)
	path = str(tmp_path / 'config.toml')
	server = config.from_toml(path)
	provisioning = provisioning_config.from_toml(path)
	policy = profile_config.from_toml(str(tmp_path / Path(server.path_to_profiles).name))
	hosts = host_config.from_toml(str(tmp_path / Path(provisioning.path_to_hosts).name))
	assert server.port == provisioning.port
	assert policy.accounts['bob'].recommended_principal == 'bob'
	assert hosts.host_entries['west'].port == 22
	for profile in policy.profiles.values():
		assert profile.allowed_hosts <= hosts.host_entries.keys()
