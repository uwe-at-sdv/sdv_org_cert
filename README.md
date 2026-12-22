# SDV SSH certificate client and TLS server

The `sdv-org-cert` distribution contains `sdv.org.cert`, the experimental
certificate client and TLS server. Requires Python 3.12+, OpenSSH `ssh-keygen`
and, for service installation, Linux with systemd. Python runtime dependencies
are supplied by the standard library.

## Install on the server

From the cloned repository, using a fixed installation directory:

```sh
sudo python3.12 -m venv /opt/sdv-org-cert/venv
sudo /opt/sdv-org-cert/venv/bin/python -m pip install .
```

Prepare `/etc/sdv/org/cert/config.toml` and the files referenced by it: SSH CA
private key, `allowed_signers`, profiles, TLS certificate chain and TLS private
key. See `examples/cert-server.toml` and `examples/cert-profiles.toml`. Use
absolute paths. The TLS certificate must match the name verified by the client.
Keep the installation and server configuration root-controlled; private keys
should be readable only by the service account (the initial unit uses root).
The installer does not create, copy or replace these configuration/key files.

```sh
sudo /opt/sdv-org-cert/venv/bin/sdv_org_cert_server --check-config
/opt/sdv-org-cert/venv/bin/sdv_org_cert_install_service --dry-run
sudo /opt/sdv-org-cert/venv/bin/sdv_org_cert_install_service
sudo systemctl start sdv-org-cert
systemctl status sdv-org-cert
journalctl -u sdv-org-cert -f
```

Both commands accept `--config /absolute/path/config.toml`; the default is
`/etc/sdv/org/cert/config.toml`. The installer embeds the absolute executable
path from its own Python environment. Always invoke the installer from the
intended service environment. It checks server configuration and TLS files,
verifies the unit, atomically installs `/etc/systemd/system/sdv-org-cert.service`,
and reloads systemd. It does not start or enable the service. Identical units
are left unchanged; an existing different unit requires `--force`. Unit symlinks
are refused. If daemon-reload fails, the unit remains installed and reload can
be retried. Reinstall the unit if the environment or config path changes.

The service logs stdout/stderr directly to the journal with unbuffered Python
output. It uses a private temporary directory and a read-only system filesystem;
no persistent spool or Unix-socket directory is required. TLS listens at the
address and port from the TOML file. The installer does not change firewall
rules. SIGINT stops the asyncio server through its normal cancellation path;
`KillMode=mixed` initially signals only the main process. The service manager
kills remaining processes after 30 seconds. An interrupted client may need to
retry; this prototype does not implement Delivery's persistent order recovery.

```sh
sudo systemctl stop sdv-org-cert
sudo systemctl restart sdv-org-cert
sudo systemctl enable sdv-org-cert  # optional: start at boot
```

## Current experiment

The client command is `sdv_org_cert_tool`. It still has experimental fixed
values in `client/cert_client.py`, including loopback destination and TLS server
name `localhost`. Review these for the office setup. Its user configuration is
`~/.sdv_org_cert/config.toml`; it also currently reads the server configuration.

The current signing backend checks profile account/principal/host/duration,
but still enables all entries in `ALL_EXTENSIONS`; profile `extensions` and
`force_command` are not yet applied. The nonce cache is in memory and resets
on restart. The service wrapper does not change these existing behaviors.

## Development

```sh
python -m pip install -e '.[dev]'
python -m pytest
```

`tests_cert/` covers the new distribution's service integration. The previous
Signer/Delivery implementation and its tests remain in the checkout for later
comparison, but are not shipped in this distribution. Its documentation is
preserved in [docs/README_SIGNER_DELIVERY.md](docs/README_SIGNER_DELIVERY.md).
