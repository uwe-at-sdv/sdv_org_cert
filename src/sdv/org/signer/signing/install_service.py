"""Install the packaged systemd unit for the current Python environment."""

from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from sdv.org.signer.signing.config import (
	DEFAULT_SIGNER_CONFIG_PATH,
	SignerConfig,
	load_signer_config,
	parse_signer_config,
)


UNIT_NAME = "sdv-signer.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
_TEMPLATE = Path(__file__).with_name("systemd") / f"{UNIT_NAME}.in"
_SAFE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")


def _directory_name(path: Path, parent: Path) -> str:
	"""Limit systemd-managed directories to a dedicated child of the base."""
	if path.parent != parent or not _SAFE_NAME.fullmatch(path.name):
		raise ValueError(f"{path} must be a dedicated direct subdirectory of {parent}")
	return path.name


def _exec_argument(value: Path) -> str:
	"""Quote a literal systemd ExecStart argument, including expansion markers."""
	text = str(value)
	if not value.is_absolute() or any(ord(char) < 32 or ord(char) == 127 for char in text):
		raise ValueError("unit paths must be absolute and contain no control characters")
	return '"' + text.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%').replace('$', '$$') + '"'


def render_unit(config: SignerConfig, config_path: Path, executable: Path) -> str:
	"""Render a foreground service using paths from the selected configuration."""
	if not _SAFE_NAME.fullmatch(config.socket_group):
		raise ValueError("socket_group is not a supported Unix group name")
	return _TEMPLATE.read_text(encoding="utf-8").format(
		socket_group=config.socket_group,
		exec_start=f"{_exec_argument(executable)} --config {_exec_argument(config_path)}",
		runtime_directory=_directory_name(config.socket_path.parent, Path('/run')),
		state_directory=_directory_name(config.state_dir, Path('/var/lib')),
	)


def write_unit(content: str, destination: Path, *, replace: bool = False) -> bool:
	"""Publish a unit atomically; preserve existing custom units unless requested."""
	if destination.is_symlink():
		raise ValueError(f"refusing to replace symlink: {destination}")
	if destination.exists():
		if destination.read_text(encoding="utf-8") == content:
			return False
		if not replace:
			raise FileExistsError(f"{destination} already exists; review it before using --force")
	fd, name = tempfile.mkstemp(prefix=f".{UNIT_NAME}-", dir=destination.parent)
	temporary_path = Path(name)
	try:
		with os.fdopen(fd, "w", encoding="utf-8") as output:
			output.write(content)
			output.flush()
			os.fchmod(output.fileno(), 0o644)
			os.fsync(output.fileno())
		if replace:
			os.replace(temporary_path, destination)
		else:
			# Atomic no-clobber publication also protects against concurrent installers.
			os.link(temporary_path, destination)
	finally:
		temporary_path.unlink(missing_ok=True)
	return True


def main(argv: Sequence[str] | None = None) -> int:
	"""Preview or install a unit, without starting/enabling it or creating CA keys."""
	parser = argparse.ArgumentParser(description="Install the SDV signer systemd service")
	parser.add_argument("--config", type=Path, default=DEFAULT_SIGNER_CONFIG_PATH)
	parser.add_argument("--dry-run", action="store_true", help="print the unit without changing the host")
	parser.add_argument("--force", action="store_true", help="replace an existing different unit file")
	args = parser.parse_args(argv)
	try:
		config_path = Path(os.path.abspath(args.config))
		executable = Path(os.path.abspath(sys.prefix)) / "bin/sdv-signer"
		if args.dry_run:
			# Preview can use a project-owned example; installation uses trusted loading.
			config = parse_signer_config(json.loads(config_path.read_text(encoding="utf-8")))
		else:
			if os.geteuid() != 0:
				raise PermissionError("installation requires root; use sudo or --dry-run")
			config = load_signer_config(config_path)
			grp.getgrnam(config.socket_group)
			for user in config.allowed_peer_users:
				pwd.getpwnam(user)
		content = render_unit(config, config_path, executable)
		if args.dry_run:
			print(content, end="")
			return 0
		if not executable.is_file() or not os.access(executable, os.X_OK):
			raise ValueError(f"signer executable is missing or not executable: {executable}")
		with tempfile.TemporaryDirectory(prefix="sdv-signer-unit-") as temporary:
			candidate = Path(temporary) / UNIT_NAME
			candidate.write_text(content, encoding="utf-8")
			subprocess.run(["systemd-analyze", "verify", str(candidate)], check=True)
		changed = write_unit(content, UNIT_PATH, replace=args.force)
		print(f"{'Installed' if changed else 'Already installed'}: {UNIT_PATH}", flush=True)
		subprocess.run(["systemctl", "daemon-reload"], check=True)
		print("Start with: systemctl start sdv-signer")
		print("Enable at boot with: systemctl enable sdv-signer")
		return 0
	except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
		print(f"sdv-signer-install-service: {exc}", file=sys.stderr)
		return 2


if __name__ == "__main__":
	raise SystemExit(main())
