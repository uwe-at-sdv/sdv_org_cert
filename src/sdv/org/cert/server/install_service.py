"""Install the packaged systemd unit for the current Python environment."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from sdv.org.cert.server.config import DEFAULT_CONFIG_PATH


UNIT_NAME = "sdv-org-cert.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
_TEMPLATE = Path(__file__).with_name("systemd") / f"{UNIT_NAME}.in"


def _exec_argument(value: Path) -> str:
	"""Quote a literal systemd ExecStart argument, including expansion markers."""
	text = str(value)
	if not value.is_absolute() or any(ord(char) < 32 or ord(char) == 127 for char in text):
		raise ValueError("unit paths must be absolute and contain no control characters")
	return '"' + text.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%').replace('$', '$$') + '"'


def render_unit(config_path: Path, executable: Path) -> str:
	"""Render the TLS server unit for the selected installation environment."""
	return _TEMPLATE.read_text(encoding="utf-8").format(
		executable=_exec_argument(executable),
		config_path=_exec_argument(config_path),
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
	parser = argparse.ArgumentParser(description="Install the SDV certificate TLS server systemd service")
	parser.add_argument("--config", type=Path, default=Path(DEFAULT_CONFIG_PATH))
	parser.add_argument("--dry-run", action="store_true", help="print the unit without changing the host")
	parser.add_argument("--force", action="store_true", help="replace an existing different unit file")
	args = parser.parse_args(argv)
	try:
		config_path = Path(os.path.abspath(args.config))
		executable = Path(os.path.abspath(sys.prefix)) / "bin/sdv_org_cert_server"
		content = render_unit(config_path, executable)
		if args.dry_run:
			print(content, end="")
			return 0
		if os.geteuid() != 0:
			raise PermissionError("installation requires root; use sudo or --dry-run")
		if not executable.is_file() or not os.access(executable, os.X_OK):
			raise ValueError(f"server executable is missing or not executable: {executable}")
		subprocess.run([str(executable), "--config", str(config_path), "--check-config"], check=True)
		with tempfile.TemporaryDirectory(prefix="sdv-org-cert-unit-") as temporary:
			candidate = Path(temporary) / UNIT_NAME
			candidate.write_text(content, encoding="utf-8")
			subprocess.run(["systemd-analyze", "verify", str(candidate)], check=True)
		changed = write_unit(content, UNIT_PATH, replace=args.force)
		print(f"{'Installed' if changed else 'Already installed'}: {UNIT_PATH}", flush=True)
		subprocess.run(["systemctl", "daemon-reload"], check=True)
		print("Start with: systemctl start sdv-org-cert")
		print("Enable at boot with: systemctl enable sdv-org-cert")
		return 0
	except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
		print(f"sdv_org_cert_install_service: {exc}", file=sys.stderr)
		return 2


if __name__ == "__main__":
	raise SystemExit(main())
