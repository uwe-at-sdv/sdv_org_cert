# SDV SSH certificate client and TLS server

The `sdv-org-cert` distribution contains `sdv.org.cert`, the experimental
certificate client and TLS server. Requires Python 3.12+, OpenSSH `ssh-keygen`
and, for service installation, Linux with systemd. Request payloads are validated with `jsonschema`, installed automatically as a
Python dependency. Other runtime facilities use the standard library.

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

The `[paths]` section must also contain:

```toml
path_to_nonce_cache = "/var/lib/sdv-org-cert/nonces.sqlite3"
```

The server (including `--check-config`) creates the database and missing parent
directories. New database files have mode 0600; the state directory has mode
0700. Existing databases are checked and reused, never silently reset after an
error. The service account needs write access to the directory as well as the
file, because SQLite creates a journal alongside the database.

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
output. It uses a private temporary directory and a read-only system filesystem,
with `/var/lib/sdv-org-cert` writable through `StateDirectory=sdv-org-cert`.
For a cache path outside that directory, provision a private directory and add
its absolute path using `ReadWritePaths=` in a systemd override. Local execution
can use any absolute writable cache path. TLS listens at the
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

Request signatures are authenticated using the request's `account` as the
identity in `allowed_signers` (`ssh-keygen -Y verify -I account`). Multiple keys
may be listed for the same account. There is no separate `signer` request field
or client setting; an old `[identity]` section can be removed from client config.
Client and server should be updated together. The certificate's `principal`
remains a separate field, authorized by the profile.

The profiles file also requires explicit account permissions:

```toml
[accounts.uwe]
allowed_principals = ["admin", "office"]

[accounts.chris]
allowed_principals = ["admin"]
```

Account permissions and profile permissions must both allow the requested
principal. Missing account entries and empty lists deny all principals; account
names and their principal lists accept identifiers only, without wildcards.
Unknown account fields are rejected. Existing profile wildcards do not override
these account restrictions. Accounts may appear in multiple profiles.
The request still contains a single `principal`; no protocol change is needed.
Existing profile files must add `[accounts.<name>]` entries before restarting.

The signing backend additionally checks profile account/principal/host/duration.
Each profile requires `force-command`: an empty string permits the client to
choose its command/shell; a nonempty string becomes the certificate's
`force-command` critical option. Unknown profile fields are rejected.
The `extensions` table is also required (it may be empty); only entries set to
`true` are enabled. See [the example profile](examples/cert-profiles.toml).
The nonce cache is a persistent SQLite database. A request can reach certificate
issuance only after its nonce reservation has committed. Database errors and a
full cache reject requests; live entries are never evicted to make room. The
default limit is 100,000 entries. SQLite reuses freed pages rather than appending
an indefinitely growing history. Database operations run in a worker thread.

The database also stores a lower bound for acceptable request timestamps. This
bound never decreases, so deleting expired nonces cannot enable replay after a
clock rollback, restart or increase of the clock-skew setting. A large forward
clock error can consequently restrict service after the clock is corrected,
until timestamps reach the stored bound again.

Keep this database on local storage with working file locks and durable writes.
Do not delete it or restore an older copy as routine maintenance: that loses
replay history. Changing the configured path to a fresh database has the same
effect. Use the same database when restarting or upgrading the service.
After upgrading an existing installation, add the path to the configuration and
reinstall the unit with `sdv_org_cert_install_service --force`, then restart it.
The transition from the old in-memory cache cannot recover previously used
nonces; wait out the old request window before enabling the upgraded service.

The commented implementation is in `server/nonce.py`. SQLite's
[transaction documentation](https://www.sqlite.org/lang_transaction.html)
explains `BEGIN IMMEDIATE`, `COMMIT` and `ROLLBACK`; the
[synchronous setting](https://www.sqlite.org/pragma.html#pragma_synchronous)
describes the durability setting used here.

## Development

Request validation uses the major version from the binary header (currently 1).
Minor and patch versions share that schema. Incompatible changes to structure
or meaning require a new major version. JSON must contain exactly the required
fields, with unique names and integer numbers only; booleans, decimal/exponent
numbers and nonfinite numbers are not accepted as integers.

Before reading the body, the server checks both lengths: payloads must contain
1..`max_length_of_request` bytes, signatures 1..8192 bytes, and the complete
44-byte header plus payload plus signature must not exceed 65536 bytes. These
are size checks, not timeouts; connection and subprocess deadlines remain S3.

Public keys must be single plain OpenSSH keys, optionally with a comment and
final line ending. Certificates and `authorized_keys` options are not accepted.
Wire structure and RSA's existing 2048-bit minimum are checked locally;
`ssh-keygen` performs the final key check before CA signing. The format checks
follow the SSH string/mpint layout and the
[OpenSSH security-key format](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f).
`from_bytes()` checks JSON/schema; `validate()` checks the public-key structure.
Directly constructed requests must go through both checks before being treated
as validated requests.

```sh
python -m pip install -e '.[dev]'
python -m pytest
```

`tests_cert/` covers the new distribution's service integration. The previous
Signer/Delivery implementation and its tests remain in the checkout for later
comparison, but are not shipped in this distribution. Its documentation is
preserved in [docs/README_SIGNER_DELIVERY.md](docs/README_SIGNER_DELIVERY.md).
