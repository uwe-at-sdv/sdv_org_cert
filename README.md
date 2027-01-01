# SDV SSH certificate client and TLS server

The `sdv-org-cert` distribution contains `sdv.org.cert`, the experimental
certificate client and TLS server. Requires Python 3.12+, OpenSSH `ssh-keygen`
and, for service installation, Linux with systemd. Request payloads are validated with `jsonschema`, installed automatically as a
Python dependency. Other runtime facilities use the standard library.

A short German guide covers [configuration](doc/source/configuration.rst) and
[provisioning](doc/source/provisioning.rst), with [example TOML files](doc/examples/).
To build the guide locally with Sphinx installed, run `make -C doc html`.

## Install on the server

The client, generator and server use `sdv-sec-util` for checked file access and
persistent nonce storage. Make its wheel available to pip (for example via
`--find-links`), or install it into the same virtual environment first.
Keep the existing nonce database path when upgrading.

For configuration and managed outputs, use directories owned by root or the
effective user (with the corresponding primary group), without group or other
write permissions. The same rule applies to input files; the service's SSH CA
and TLS private keys must also exclude group and other read access. Symlinked
path components are rejected. For temporary configuration or generator output,
use a private directory created with `mktemp -d` under the system's sticky
`/tmp`. The generated standalone script still runs with the standard library.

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

Service and provisioning settings share this TOML file but have independent
loaders. The service and `--check-config` do not require or check
`path_to_trusted_ca_certificate`, `path_to_hosts`, `path_to_client_instructions`,
`cert_service_hostname` or the `[provisioning]` section. Missing provisioning
files therefore do not prevent service startup.
The provisioning generator uses `provisioning_config` and checks its own input
files, sharing `path_to_profiles` and `network.port` with the service. It does
not require the SSH CA private key, TLS private key or nonce database.

Generate a standalone provisioning script with:

```sh
sdv_org_cert_gen_provisioning_script --config /etc/sdv/org/cert/config.toml --output setup-cert.py
```

The optional absolute `provisioning.path_to_provisioning_script` sets the default
output file. `--output` overrides it (relative CLI paths are allowed); `--output -`
selects stdout. Without either path, output goes to stdout. Files are published
atomically with permissions 0644; use `--force` to replace an existing file.
The generator reports the destination on stderr and returns a nonzero exit code
on failure. The parent directory must already exist. Run the result with Python.

The generator shares `[cert].namespace` with the server. It loads its template
and default instructions from package resources; optional
`paths.path_to_client_instructions` selects a custom UTF-8 instruction file. Set
`paths.path_to_client_instructions_keygen` to customize the text shown before
each new key pair’s passphrase prompt. Both files support the same placeholders.
`:ADMIN_NAME:` and `:ADMIN_EMAIL:` are expanded during generation, while local
placeholders such as `:USERDIR:` remain for the later client installation step.
Run the generated script as the target user, without sudo:

```sh
python3 setup-cert.py --account alice --device notebook --dry-run
python3 setup-cert.py --account alice --device notebook
```

It prepares `~/.ssh`, `~/.sdv_org_cert`, an Ed25519 authentication key ending in
`_perm_sdv_org_cert`, a key for the recommended role, and
`~/.sdv_org_cert/root-ca-<cert-service-hostname>.crt`.
Each role certificate path also includes `via_<signer-name>_<fp>`,
where `<fp>` is the first 8 bytes of the SSH user CA SHA-256 fingerprint, written
as 16 lowercase hex characters. The private/public key paths do not include this
suffix. The generator reads the SSH CA public key from `path_to_ssh_ca_public_key`
or the conventional `path_to_ssh_ca.pub` path; it never includes that public key
or the private CA key in the generated script.
Use `--principal` to select another offered role; repeat to add roles.
Account/device defaults come from the local user/hostname on first execution
and are then preserved in `provisioning-state.json`. An explicit conflicting
identity is rejected. New keys use ssh-keygen's interactive passphrase prompt;
existing pairs are checked and preserved. Pair checks on encrypted keys may
also request their passphrase during `--dry-run`. The suffix `perm` is reserved
for authentication and cannot be selected as a role with this naming scheme.

The final report lists absolute paths created, modified (including permissions),
or left unchanged. On failure it reports completed changes; it does not roll them
back. Dry runs only report planned changes. An interrupted run can be retried;
incomplete key pairs require manual inspection. Directories use 0700 and newly
written files 0600. Symlinks, hardlinks, foreign owners and paths writable by
other users are rejected. A changed TLS trust anchor requires interactive approval.

Send only the indicated `_perm_sdv_org_cert.pub` file to the administrator for registration
in `allowed_signers`. The default instructions use `:AUTH_PUBLIC_KEY:` for this
exact path. Set the optional server setting `network.cert_service_hostalias` to use a short
name such as `neoguul` in the signer ID. Otherwise the generator uses
`cert_service_hostname`. After installation the script prints the certificate
retrieval command for the generated configuration. The script writes a versioned client configuration named
`~/.sdv_org_cert/config_signed_by_<signer-name>_<fp>.toml` and updates it when you
add a principal. It writes SSH host entries to the matching
`~/.ssh/config.d/sdv-org-cert-via_<signer-name>_<fp>.conf`; `<fp>` is the 16-digit
SSH CA fingerprint suffix used in certificate filenames. Each signer gets a
separate file and client configuration. The recommended principal uses aliases
such as `neoguul-via-gilgamesh_<fp>`; additional principals include their role,
such as `neoguul-office-via-gilgamesh_<fp>`. Each file gets an explicit global
Include in `~/.ssh/config`. Existing SSH entries that set a conflicting
`HostName`, `Port`, `User`, `IdentityFile` or `CertificateFile` stop
provisioning. Review the selected alias with `ssh -G <alias>`.
Provisioning does not install the Python package or fetch certificates
automatically. Install the package in the user's environment and run
`sdv_org_cert_get_certificate` when a certificate is needed. An existing
unmarked client config is preserved and causes provisioning to stop so a
hand-maintained file is never silently replaced.

The new client configuration contract is implemented in `client/config.py`;
[examples/cert-client.toml](examples/cert-client.toml) shows format version 1.
It stores account/device and a locally installed `default_principal`, the service
endpoint, TLS verification name (defaulting to the service hostname), SSHSIG
namespace, authentication key and CA paths. Each principal entry names its profile, private
key, public key, certificate output, default/maximum validity and SSH host aliases.
The config format version is independent of the certificate protocol version.

Host mappings are connection information, not certificate restrictions; role host
lists may be empty. Neither client configuration nor certificate requests contain
`target_host`. Profile `allowed_hosts` now serves provisioning only; issuance is
authorized by account/principal/profile permissions. Certificate key IDs use
account and principal. During local development the existing protocol major 1
was updated in place; payloads with the old `target_host` field are rejected.
The default principal must be present in `principals`; it need not equal the server's
recommendation when only a different role was installed.

`config.from_toml()` and `config.from_dict()` validate without requiring files to
exist or contacting a server. Paths must be absolute or start with `~/`; the loader
expands and lexically normalizes them. Different CA/key/certificate fields must
not resolve to the same lexical path. This does not replace filesystem ownership,
symlink or key-pair checks when the files are installed or used. Unknown fields,
unsupported versions, invalid references, reserved principal `perm_sdv_org_cert`, and invalid
types/ranges are rejected. Loaded data is a local snapshot, not an authorization.

`to_toml()` (also `str(config)`) validates and serializes the contract;
`write(path, overwrite=False)` atomically creates a 0600 file in an existing parent
directory. Overwriting requires `overwrite=True`. The experimental `cert_client.py`
continues using its old unversioned format through `client/legacy_config.py`.

The new API in `client/client.py` uses only the explicit client configuration:

```python
import asyncio
from sdv.org.cert.client.config import config
from sdv.org.cert.client.client import certificate_client

cfg = config.from_toml("~/.sdv_org_cert/config_signed_by_<signer-name>_<fp>.toml")
response = asyncio.run(certificate_client(cfg).request_certificate())
# Optional: request_certificate("admin", validity_sec=600)
# Or install after validation:
# path = asyncio.run(certificate_client(cfg).fetch_certificate("admin", validity_sec=600))
```

It uses `cert_service_hostname`/`cert_service_port` for the TCP connection and
`tls_server_name` for TLS verification/SNI, with the configured CA file. Request
signatures use `path_to_sign_key` and `namespace`; the selected principal provides
the public key to certify, profile and requested validity. No server configuration
or server modules are loaded. The old experimental client remains separate.

The API raises exceptions on signing/transport errors, malformed responses or
server rejection. OpenSSH is found as `ssh-keygen` on PATH unless an explicit
`ssh_keygen` constructor argument is provided. Signing and networking have separate
timeouts (120 and 30 seconds). `request_certificate()` returns the protocol
response without writing it. `fetch_certificate()` also checks that OpenSSH can
parse the returned user certificate, that its public-key fingerprint matches the
configured key and that its sole principal is the selected principal. It then
installs the certificate atomically at `path_to_certificate` with mode 0600.
Failed requests and failed checks leave an existing certificate file untouched.

The command line entry point is `sdv_org_cert_get_certificate`:

```sh
sdv_org_cert_get_certificate
sdv_org_cert_get_certificate --signer neoguul
sdv_org_cert_get_certificate --principal office --validity-sec 3600
sdv_org_cert_get_certificate --config ~/.sdv_org_cert/config_signed_by_<signer-name>_<fp>.toml
```

With no options it uses the default config path and configured default principal
and validity. The server authorizes each request against its current policy; a
local config is only a selection snapshot.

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

## Server authorization and policy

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
recommended_principal = "admin"

[accounts.chris]
allowed_principals = ["admin"]
```

`recommended_principal` is required when an account allows multiple distinct
principals. With one principal it is optional and defaults to that principal;
with no principals it must be omitted and the account has no recommendation.
An explicit recommendation must be a permitted principal. It guides provisioning
only and does not restrict requests for other authorized principals.

Account permissions and profile permissions must both allow the requested
principal. Missing account entries and empty lists deny all principals; account
names and their principal lists accept identifiers only, without wildcards.
Unknown account fields are rejected. Each profile must list at least one
principal, and each principal may belong to exactly one profile. Principal
wildcards are not allowed. Every principal referenced by an account must be
defined in a profile. These relationships are checked when loading the file,
including `--check-config`; duplicate assignments report both profile names.
Wildcards for profile accounts or hosts do not override account permissions.
Accounts may use principals from multiple profiles. Nonempty profiles need not
currently be assigned to an account; this rule prevents profiles without roles,
not profiles without active users.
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
preserved in [obsolete/README_SIGNER_DELIVERY.md](obsolete/README_SIGNER_DELIVERY.md).
