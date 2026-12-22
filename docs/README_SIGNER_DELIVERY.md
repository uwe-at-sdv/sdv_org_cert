# SDV signer and delivery

Standalone Python distribution under the `sdv.org.signer` namespace,
extracted from Fluffy. Requires Python 3.12 or newer, Linux Unix sockets with
`SOCK_SEQPACKET` and `SO_PEERCRED`, and OpenSSH `ssh-keygen`.

The signer enforces certificate policy and owns CA access, persistent local
orders and the certificate spool. Delivery authenticates signed client requests,
tracks orders and retrieves certificates through the signer socket.
There is no public network listener yet and no Fluffy dependency.

```text
sdv.org.signer
├── delivery          # Public authentication, orders and pickup
│   └── common        # Public messages and schemas
├── signing           # Local service, policy, CA backend and spool
├── local_protocol    # Shared Delivery-to-Signing contract
├── schema            # Local protocol schemas
├── errors            # Local protocol and backend errors
└── trusted_file      # Trusted-file checks shared by both services
```

Delivery and Signing remain separate processes and privilege boundaries.
The public API is in `sdv.org.signer.delivery.common.messages`; the service
entrypoint is `sdv.org.signer.signing.service:main`. Existing integrations
must update their imports and reinstall the package to refresh `sdv-signer`.

## Development

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest
.venv/bin/python -m mypy
```

Both `tests_signer/` and `tests_delivery/` are included. Pytest uses importlib
mode because the suites contain modules with identical basenames.
Historical `obsolete/` modules and `test_request_handler.py`, which imports
them, are excluded. The legacy `delivery.protocol` module and its schemas have
been removed. Policy tests use local requests; transport tests verify that
current public Delivery requests are rejected at the local boundary.
The existing entitlement-file format is retained; `allowed_client_key_ids`
is not evaluated by the local signer, which authenticates its Unix peer.

## Local service

`examples/signer.json` and `examples/entitled_for_certificate.json` illustrate
the service configuration and certificate policy. Configure trusted files,
the CA, peer identities and directories for the intended host before starting:

The socket's parent directory must already exist and allow the delivery user
to traverse it. The signer creates the socket itself. For a root-run service
with socket group `users` and socket `/run/sdv-signer/signer.sock`, prepare it
with `sudo install -d -o root -g users -m 0750 /run/sdv-signer`.
Directories under `/run` must be recreated after reboot; a future systemd unit
can manage this through `RuntimeDirectory=`.

```sh
.venv/bin/sdv-signer --config /etc/sdv/signer/signer-test.json
```

The service logs to stderr using Python's `logging` module (default: `INFO`),
including timestamps and logger names. Startup output lists the configuration,
policy, CA-key and executable paths, state database, spool and work directories,
socket path and permitted peers. A separate readiness message appears after
the socket starts listening. Key contents are never logged. Use
`--log-level WARNING` to suppress informational startup messages. Stderr can be
captured by the service manager or redirected to a file.

`SIGTERM` and `SIGINT` request an orderly shutdown. The service finishes an
already running request, including persisting its result, then closes the Unix
socket and SQLite database. Idle socket waits check for shutdown every 200 ms;
a connected client that sends no request cannot prevent shutdown. Response
writes in the foreground service are also bounded to 200 ms, so a client that
does not receive its response cannot hold up exit. Persisted results remain
available for retry. Shutdown waits for an active backend call to return; it
does not impose a signing timeout. `SIGKILL` cannot perform this cleanup.

The diagnostic programs accept explicit connection and authentication arguments:

```sh
.venv/bin/python tools/probe_signer_local.py --help
.venv/bin/python tools/probe_delivery_local_signer.py --help
.venv/bin/python tools/probe_delivery_end_to_end.py --help
```

## systemd installation

After installing this distribution with pip, use the installer from that same
Python environment. It uses the environment's absolute `bin/sdv-signer` path:

```sh
/opt/sdv-signer/venv/bin/sdv-signer-install-service --dry-run
sudo /opt/sdv-signer/venv/bin/sdv-signer-install-service
sudo systemctl start sdv-signer
systemctl status sdv-signer
journalctl -u sdv-signer -f
```

Replace `/opt/sdv-signer/venv` with the actual installation environment. For a
production root service, keep that environment and its installed code owned
and writable only by root. An editable development installation continues to
execute the source checkout.

The installer reads the existing trusted `/etc/sdv/signer/signer.json` (or
`--config PATH`), validates the generated unit with `systemd-analyze verify`,
installs `/etc/systemd/system/sdv-signer.service` and runs `daemon-reload`.
It does not create policy files, CA keys or Unix accounts, start the service,
or enable autostart. An identical unit is left unchanged; replacing a different
unit requires `--force`. Symlinks, including masked units, are not replaced.
Preview with `--dry-run` prints the unit without requiring root or changing files.
If daemon-reload fails after installation, the unit remains installed; rerun
`sudo systemctl daemon-reload` once the cause is resolved.

The socket parent must be a dedicated direct subdirectory of `/run`, and the
state directory a dedicated direct subdirectory of `/var/lib`. systemd creates
these from the selected configuration. The service runs as root with the
configured socket group; the runtime directory has mode `0750`, state `0700`.
It writes only to the managed directories and its private temporary directory.
Stop any manually running instance using the same socket before starting it.

```sh
sudo systemctl stop sdv-signer
sudo systemctl restart sdv-signer
sudo systemctl enable sdv-signer  # optional: start at boot
```

`KillMode=mixed` sends SIGTERM to the signer first, allowing an active backend
to finish. After 60 seconds systemd forcibly stops remaining processes.
Unexpected failures restart the service after five seconds, with a start limit
of three attempts per minute. `Type=exec` confirms process execution, not socket
readiness; look for the `Signer ready` journal message.

The end-to-end probe requires a running test signer and suitable authentication
keys and policy. Delivery's `allowed_signers` registry authenticates requests;
the signer's entitlement policy independently limits certificates.

See `PLAN_SIGN_SERVICE` for the design and remaining integration work. The
original Fluffy checkout is retained until extraction verification is complete.
