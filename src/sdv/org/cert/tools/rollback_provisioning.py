"""Preview the files associated with one SDV certificate provisioning setup."""
from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from sdv.org.cert.client.config import config
from sdv.org.cert.common.exceptions import error_base
from sdv.org.cert.common.file_access import checked_directory, open_input, publish
from sdv.org.cert.common.util import (
	BOLD,
	GREEN,
	RESET,
	YELLOW,
	csi,
	csi_path,
	print_error,
	print_info,
	print_note,
	print_warn,
	)


# These headers are written by the provisioning template. They let the planner
# distinguish managed files from files that merely happen to have similar names.
CLIENT_CONFIG_MARKER = b'# managed by sdv-org-cert-provisioning v1\n'
SSH_CONFIG_MARKER = b'# managed by sdv-org-cert-provisioning v1\n'
CONFIG_NAME_RE = re.compile(r'^config_signed_by_(.+)_([0-9a-f]{16})\.toml$')


@dataclass(frozen=True)
class rollback_item:
	"""One read-only finding in the preview; execution is added in a later step."""

	label: str
	path: Path
	status: str
	detail: str = ''
	# The signature lets the post-sudo preview detect changes made after the
	# user's first confirmation. It is not a substitute for checking again at
	# the exact file operation.
	signature: tuple[object, ...] | None = None


@dataclass(frozen=True)
class rollback_plan:
	"""Validated description of one signer-specific provisioning setup."""

	config_path: Path
	signer_id: str
	account: str
	device: str
	items: tuple[rollback_item, ...]
	notes: tuple[str, ...]


def config_for_signer(name: str, directory: Path) -> Path:
	"""Return the unique generated client config selected by signer name."""
	try:
		info = directory.lstat()
	except FileNotFoundError:
		info = None
	if info is not None and (
			not stat.S_ISDIR(info.st_mode)
			or info.st_uid != os.geteuid()
			or info.st_mode & 0o022
	):
		raise ValueError(f'Client config directory is not a private user-owned directory: {directory}')
	pattern = re.compile(r'^config_signed_by_' + re.escape(name) + r'_[0-9a-f]{16}\.toml$')
	try:
		matches = sorted(path for path in directory.iterdir() if pattern.fullmatch(path.name))
	except FileNotFoundError:
		matches = []
	if not matches:
		raise ValueError(f'No generated configuration for signer {name!r} in {directory}')
	if len(matches) > 1:
		options = ', '.join(path.name for path in matches)
		raise ValueError(f'Ambiguous signer {name!r} in {directory}: {options}. Select one with --config.')
	return matches[0]


def select_config(config_path: str | None, signer: str | None) -> tuple[Path, str]:
	"""Resolve one config path and its provisioning signer ID."""
	client_dir = Path.home() / '.sdv_org_cert'
	if signer is not None:
		path = config_for_signer(signer, client_dir)
	else:
		if config_path is None:
			raise ValueError('Specify exactly one of --config or --signer')
		path = Path(config_path).expanduser()
		# A rollback selection is deliberately limited to generated configs in the
		# conventional client directory. A hand-written config is not provenance.
		path = Path(os.path.abspath(path))
	if path.parent != client_dir:
		raise ValueError(f'Expected a generated client config directly in {client_dir}: {path}')

	match = CONFIG_NAME_RE.fullmatch(path.name)
	if match is None:
		raise ValueError(f'Config filename does not identify a provisioning signer: {path.name}')
	return path, match.group(1) + '_' + match.group(2)


def _read_managed_file(path: Path, marker: bytes, label: str) -> bytes:
	"""Read a file through the checked file API and require its managed header."""
	with open_input(path) as stream:
		content = stream.read()
	if not content.startswith(marker):
		raise ValueError(f'{label} is not marked as managed by provisioning: {path}')
	return content


def _stat_signature(info: os.stat_result) -> tuple[int, ...]:
	"""Capture stable metadata for a second preview and the final mutation."""
	return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
			info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _file_status(path: Path, *, expected_owner: int) -> tuple[str, str, tuple[int, ...] | None]:
	"""Classify an entry without following symlinks or changing anything."""
	try:
		info = path.lstat()
	except FileNotFoundError:
		return 'absent', 'already missing', None
	signature = _stat_signature(info)
	if not stat.S_ISREG(info.st_mode):
		return 'preserve', 'not a regular file (symlinks are never followed)', signature
	if info.st_uid != expected_owner:
		return 'preserve', f'owned by UID {info.st_uid}, expected UID {expected_owner}', signature
	if info.st_mode & 0o022:
		return 'preserve', 'group/other-writable file requires manual review', signature
	return 'candidate', 'regular file owned by the current user', signature


def _add_file_item(items: list[rollback_item], label: str, path: Path, owner: int) -> None:
	status, detail, signature = _file_status(path, expected_owner=owner)
	items.append(rollback_item(label, path, status, detail, signature))


def _managed_include_status(
	ssh_config: Path, fragment: Path, owner: int,
) -> tuple[str, str, tuple[int, ...] | None]:
	"""Find only the exact Include line emitted by the provisioning template."""
	status, detail, signature = _file_status(ssh_config, expected_owner=owner)
	if status == 'absent':
		return 'absent', detail, signature
	if status != 'candidate':
		return 'preserve', detail, signature
	try:
		with open_input(ssh_config) as stream:
			lines = stream.read().decode('utf-8').splitlines()
	except (OSError, UnicodeDecodeError) as exc:
		return 'preserve', f'cannot safely inspect SSH config: {exc}', signature

	expected = f'Include ~/.ssh/config.d/{fragment.name}'
	matches = [line.strip() for line in lines if line.strip() == expected]
	if len(matches) == 1:
		return 'candidate', 'one exact provisioning Include line', signature
	if len(matches) > 1:
		return 'preserve', 'multiple exact Include lines; manual review required', signature
	return 'absent', 'no exact provisioning Include line found', signature


def _directory_status(
	path: Path, allowed_entries: set[str], owner: int,
) -> tuple[str, str, tuple[object, ...] | None]:
	"""Report whether a directory could become empty after this rollback."""
	try:
		info = path.lstat()
	except FileNotFoundError:
		return 'absent', 'directory does not exist', None
	signature: tuple[object, ...] = _stat_signature(info)
	if not stat.S_ISDIR(info.st_mode):
		return 'preserve', 'not a real directory', signature
	if info.st_uid != owner:
		return 'preserve', f'owned by UID {info.st_uid}, expected UID {owner}', signature
	try:
		entries = {entry.name for entry in path.iterdir()}
	except OSError as exc:
		return 'preserve', f'cannot inspect directory: {exc}', signature
	signature = (*signature, *sorted(entries))
	if not entries:
		return 'candidate', 'already empty; remove only with rmdir', signature
	if entries <= allowed_entries:
		return 'candidate', 'will be empty after the listed managed file is removed', signature
	return 'preserve', 'contains other entries and must remain', signature


def _other_config_uses_path(selected: Path, client_dir: Path, *targets: Path) -> str | None:
	"""Find another generated config that references target, or report uncertainty."""
	try:
		candidates = sorted(p for p in client_dir.iterdir() if p.match('config_signed_by_*.toml'))
	except OSError as exc:
		return f'cannot inspect other signer configs: {exc}'
	for candidate in candidates:
		if candidate == selected:
			continue
		# If another config cannot be safely inspected, retaining the shared CA
		# is safer than guessing that this signer is its only user.
		try:
			_read_managed_file(candidate, CLIENT_CONFIG_MARKER, 'Other client configuration')
			other = config.from_toml(str(candidate))
		except Exception as exc:
			return f'cannot establish references from {candidate}: {exc}'
		if Path(other.path_to_root_certificate) in targets or Path(other.path_to_sign_key) in targets:
			return f'also referenced by {candidate.name}'
		if any(Path(value) in targets for role in other.principals.values()
			   for value in (role.path_to_private_key, role.path_to_public_key, role.path_to_certificate)):
			return f'also referenced by {candidate.name}'
	return None


def _permanent_key_item(selected: Path, client_dir: Path, key: Path, owner: int) -> rollback_item:
	"""Offer permanent-key deletion only when no other generated config uses it."""
	private_status, private_detail, private_signature = _file_status(key, expected_owner=owner)
	public_key = Path(str(key) + '.pub')
	public_status, public_detail, public_signature = _file_status(public_key, expected_owner=owner)
	shared_by = _other_config_uses_path(selected, client_dir, key)
	if shared_by is not None:
		return rollback_item(
			'Retain permanent authentication key pair', key, 'retain',
			f'{shared_by}; private: {private_status} ({private_detail}); '
			f'public: {public_status} ({public_detail})',
			(private_signature, public_signature),
		)
	return rollback_item(
		'Optional permanent authentication key pair', key, 'optional',
		f'private: {private_status} ({private_detail}); '
		f'public: {public_status} ({public_detail}); no other generated config references it',
		(private_signature, public_signature),
	)


def build_plan(config_path: str | None = None, signer: str | None = None) -> rollback_plan:
	"""Build a read-only rollback preview for a generated client config."""
	if os.geteuid() == 0 or os.environ.get('SUDO_USER'):
		raise ValueError('Start the preview as the target user, without sudo/root')
	if config_path is not None and signer is not None:
		raise ValueError('Choose either --config or --signer')

	path, signer_id = select_config(config_path, signer)
	_read_managed_file(path, CLIENT_CONFIG_MARKER, 'Client configuration')
	cfg = config.from_toml(str(path))
	home = Path.home()
	ssh_dir = home / '.ssh'
	config_dir = ssh_dir / 'config.d'
	client_dir = home / '.sdv_org_cert'
	owner = os.geteuid()

	# Treat the generated client config as the source of identity and cert paths,
	# then verify every path against the naming rules from the provisioning tool.
	items: list[rollback_item] = []
	_add_file_item(items, 'Remove generated client configuration', path, owner)

	ca_path = Path(cfg.path_to_root_certificate)
	expected_ca = client_dir / f'root-ca-{cfg.cert_service_hostname}.crt'
	if ca_path != expected_ca:
		raise ValueError(f'Unexpected TLS root certificate path in generated config: {ca_path}')
	ca_shared_by = _other_config_uses_path(path, client_dir, ca_path)
	if ca_shared_by is None:
		_add_file_item(items, 'Remove signer TLS root certificate', ca_path, owner)
	else:
		status, detail, signature = _file_status(ca_path, expected_owner=owner)
		items.append(rollback_item('Retain shared signer TLS root certificate', ca_path,
								   'retain', f'{ca_shared_by}; {detail}', signature))

	ssh_fragment = config_dir / f'sdv-org-cert-via_{signer_id}.conf'
	fragment_status, fragment_detail, fragment_signature = _file_status(ssh_fragment, expected_owner=owner)
	if fragment_status == 'candidate':
		try:
			_read_managed_file(ssh_fragment, SSH_CONFIG_MARKER, 'SSH config fragment')
		except (OSError, ValueError) as exc:
			fragment_status, fragment_detail = 'preserve', str(exc)
	items.append(rollback_item('Remove managed SSH config fragment', ssh_fragment,
								fragment_status, fragment_detail, fragment_signature))

	ssh_config = ssh_dir / 'config'
	include_status, include_detail, include_signature = _managed_include_status(ssh_config, ssh_fragment, owner)
	items.append(rollback_item('Remove exact Include line from SSH config', ssh_config,
								include_status, include_detail, include_signature))

	# Several signers can certify the same key pair. Keep both halves together.
	for principal, principal_cfg in sorted(cfg.principals.items()):
		base = ssh_dir / f'id_ed25519_{cfg.account}_{cfg.device}_{principal}'
		if Path(principal_cfg.path_to_private_key) != base:
			raise ValueError(f'Unexpected private key path for principal {principal!r}')
		if Path(principal_cfg.path_to_public_key) != Path(str(base) + '.pub'):
			raise ValueError(f'Unexpected public key path for principal {principal!r}')
		expected_cert = Path(str(base) + f'_via_{signer_id}-cert.pub')
		certificate = Path(principal_cfg.path_to_certificate)
		if certificate != expected_cert:
			raise ValueError(f'Unexpected certificate path for principal {principal!r}: {certificate}')
		public = Path(principal_cfg.path_to_public_key)
		shared_pair = _other_config_uses_path(path, client_dir, base, public)
		for label, target, reference in (
			('certificate', certificate, _other_config_uses_path(path, client_dir, certificate)),
			('public key', public, shared_pair),
			('private key', base, shared_pair),
		):
			if reference:
				items.append(rollback_item(f'Retain {label} for principal {principal}', target, 'retain', reference))
			else:
				_add_file_item(items, f'Remove {label} for principal {principal}', target, owner)

	auth_key = Path(cfg.path_to_sign_key)
	expected_auth = ssh_dir / f'id_ed25519_{cfg.account}_{cfg.device}_perm_sdv_org_cert'
	if auth_key != expected_auth:
		raise ValueError(f'Unexpected permanent authentication key path: {auth_key}')
	# The provisioning state records user/device/principal identity globally, not
	# signer-specific ownership. Keep it until a future schema can track references.
	state = client_dir / 'provisioning-state.json'
	items.append(rollback_item('Shared provisioning state', state, 'retain',
								'not signer-specific; retained during this rollback'))
	items.append(rollback_item('Provisioning-managed directory permissions', ssh_dir, 'retain',
								'previous modes are not recorded; do not restore guessed permissions'))
	items.append(rollback_item('Provisioning-managed directory permissions', client_dir, 'retain',
								'previous modes are not recorded; do not restore guessed permissions'))

	fragment_entries = {ssh_fragment.name} if fragment_status == 'candidate' else set()
	directory_status, directory_detail, directory_signature = _directory_status(config_dir, fragment_entries, owner)
	items.append(rollback_item('Remove config.d if empty after rollback', config_dir,
								directory_status, directory_detail, directory_signature))

	# The permanent client-authentication key can be shared by all signer configs.
	# Offer deletion only when the generated-config scan finds no other reference.
	items.append(_permanent_key_item(path, client_dir, auth_key, owner))

	return rollback_plan(path, signer_id, cfg.account, cfg.device, tuple(items), (
		'Provisioning state and identity keys can be shared by multiple signers.',
		'No files have been changed. Directory permissions are not restored because their previous modes were not recorded.',
	))


def build_parser() -> argparse.ArgumentParser:
	parser = argparse.ArgumentParser(
		description='Preview files associated with one SDV certificate provisioning setup; does not delete anything.')
	# A rollback must always identify one concrete setup. Avoid choosing a
	# default config implicitly because the user should see the exact target.
	selection = parser.add_mutually_exclusive_group(required=True)
	selection.add_argument('--config', metavar='PATH',
						   help='path to the generated client config')
	selection.add_argument('--signer', metavar='NAME',
						   help='select the unique generated client config for this signer')
	return parser


def print_plan(plan: rollback_plan) -> None:
	"""Render the read-only plan with the shared CSI message style."""
	print_info('Rollback preview (no files changed):')
	print_note(f'Configuration: {csi_path(str(plan.config_path))}')
	print_note(f'Signer: {plan.signer_id}; account: {plan.account}; device: {plan.device}')

	def show_item(item: rollback_item) -> None:
		if item.status == 'candidate':
			status = f'{csi(GREEN, BOLD)}candidate{csi(RESET)}'
		elif item.status in {'preserve', 'retain', 'optional'}:
			status = f'{csi(YELLOW, BOLD)}{item.status}{csi(RESET)}'
		else:
			status = item.status
		print_note(f'* {item.label}: {csi_path(str(item.path))} [{status}]')
		if item.detail:
			print(f'    {item.detail}', flush=True)

	print_info('Candidates:')
	candidates = [item for item in plan.items if item.status == 'candidate']
	if candidates:
		for item in candidates:
			show_item(item)
	else:
		print_note('* None')

	print_info('Optional:')
	optional = [item for item in plan.items if item.status == 'optional']
	if optional:
		for item in optional:
			show_item(item)
	else:
		print_note('* None')

	print_info('Retain:')
	retained = [item for item in plan.items if item.status not in {'candidate', 'optional'}]
	if retained:
		for item in retained:
			show_item(item)
	else:
		print_note('* None')

	for note in plan.notes:
		print_warn(note)


def ask_yes_no(question: str) -> bool:
	"""Ask until the user gives an explicit y/n answer."""
	while True:
		answer = input(f'{question} [y/n]: ').strip().lower()
		if answer in {'y', 'yes'}:
			return True
		if answer in {'n', 'no', ''}:
			return False
		print_warn('Please answer y or n.')


def _check_file_signature(path: Path, expected: tuple[int, ...]) -> os.stat_result:
	"""Recheck the file immediately before acting on its directory entry."""
	info = path.lstat()
	if _stat_signature(info) != expected:
		raise ValueError(f'Path changed after preview; nothing further will be removed: {path}')
	if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
		raise ValueError(f'File no longer meets the rollback policy: {path}')
	return info


def _require_file_signature(item: rollback_item) -> tuple[int, ...]:
	"""Validate the generic stored signature before treating it as file metadata."""
	if item.signature is None or any(type(value) is not int for value in item.signature):
		raise ValueError(f'Missing or invalid file signature for {item.path}')
	return cast(tuple[int, ...], item.signature)


def _unlink_file(path: Path, expected: tuple[int, ...]) -> None:
	"""Remove one unchanged user-owned regular file without following links."""
	with checked_directory(path.parent) as directory:
		parent_fd = directory._descriptor()
		info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
		if _stat_signature(info) != expected:
			raise ValueError(f'Path changed after preview; refusing to remove: {path}')
		if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
				or info.st_mode & 0o022):
			raise ValueError(f'File no longer meets the rollback policy: {path}')
		# The held parent descriptor and no-follow stat bind the check to the
		# exact entry that unlink removes, even if a path component is renamed.
		os.unlink(path.name, dir_fd=parent_fd)
		os.fsync(parent_fd)


def _remove_include_line(item: rollback_item, fragment: Path) -> None:
	"""Remove only the one exact global Include line added by provisioning."""
	signature = _require_file_signature(item)
	info = _check_file_signature(item.path, signature)
	with open_input(item.path) as stream:
		content = stream.read()
	try:
		lines = content.decode('utf-8').splitlines(keepends=True)
	except UnicodeDecodeError as exc:
		raise ValueError(f'SSH config changed to non-UTF-8 content: {item.path}') from exc
	expected = f'Include ~/.ssh/config.d/{fragment.name}'
	matches = [index for index, line in enumerate(lines) if line.strip() == expected]
	if len(matches) != 1:
		raise ValueError(f'Expected exactly one managed Include line in {item.path}')
	updated = ''.join(line for index, line in enumerate(lines) if index != matches[0]).encode('utf-8')
	# Preserve the user's existing mode while publishing the edited config
	# atomically. The preview signature is checked again immediately beforehand.
	_check_file_signature(item.path, signature)
	publish(item.path, updated, mode=stat.S_IMODE(info.st_mode), replace=True)


def _remove_empty_directory(item: rollback_item) -> None:
	"""Remove config.d only when it is still an owned, real, empty directory."""
	with checked_directory(item.path.parent) as parent:
		parent_fd = parent._descriptor()
		info = os.stat(item.path.name, dir_fd=parent_fd, follow_symlinks=False)
		if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
				or info.st_mode & 0o022):
			raise ValueError(f'Directory no longer meets the rollback policy: {item.path}')
		child_fd = os.open(item.path.name,
						   os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
						   dir_fd=parent_fd)
		try:
			if os.listdir(child_fd):
				raise ValueError(f'Directory is no longer empty; keeping it: {item.path}')
		finally:
			os.close(child_fd)
		# rmdir is used instead of recursive deletion; a concurrent new entry
		# makes it fail safely rather than deleting unrelated files.
		os.rmdir(item.path.name, dir_fd=parent_fd)
		os.fsync(parent_fd)


def apply_candidates(plan: rollback_plan) -> None:
	"""Apply only the regular-file and empty-directory candidates in the plan."""
	candidates = [item for item in plan.items if item.status == 'candidate' and item.path != plan.config_path]
	# Remove the Include first so SSH never points at a fragment while it is
	# being removed. The other entries are removed one by one, without globs.
	for item in candidates:
		if item.label == 'Remove exact Include line from SSH config':
			fragment = plan.config_path.parent.parent / '.ssh' / 'config.d' / f'sdv-org-cert-via_{plan.signer_id}.conf'
			_remove_include_line(item, fragment)
			print_note(f'Removed managed Include line from {csi_path(str(item.path))}')

	for item in candidates:
		if item.label == 'Remove exact Include line from SSH config':
			continue
		if item.label == 'Remove config.d if empty after rollback':
			_remove_empty_directory(item)
			print_note(f'Removed empty directory {csi_path(str(item.path))}')
			continue
		_unlink_file(item.path, _require_file_signature(item))
		print_note(f'Removed {csi_path(str(item.path))}')


def delete_permanent_key(plan: rollback_plan, item: rollback_item) -> None:
	"""Remove the permanent key pair only after its separate confirmation."""
	if item.signature is None or len(item.signature) != 2:
		print_warn('Permanent key pair status is incomplete; leaving it untouched.')
		return
	private_signature, public_signature = item.signature
	if (not isinstance(private_signature, tuple) or not isinstance(public_signature, tuple)
			or any(type(value) is not int for value in private_signature)
			or any(type(value) is not int for value in public_signature)):
		print_warn('Permanent key pair is not fully present and safe; leaving it untouched.')
		return
	private_signature = cast(tuple[int, ...], private_signature)
	public_signature = cast(tuple[int, ...], public_signature)
	private_key = item.path
	public_key = Path(str(private_key) + '.pub')
	# Remove the public half first. If the second operation fails, the private
	# key remains and the user can still recover or inspect it.
	_unlink_file(public_key, public_signature)
	_unlink_file(private_key, private_signature)
	print_note(f'Removed permanent key pair {csi_path(str(private_key))}')


def _authorize_with_sudo() -> None:
	"""Require the deliberate sudo step but keep file operations unprivileged."""
	# Every target is inside the current user's home. Running the remover as
	# root would change HOME and make ownership checks weaker, so sudo is used
	# only to obtain an explicit authorization before continuing as this user.
	result = subprocess.run(['sudo', '-v'], check=False)
	if result.returncode != 0:
		raise ValueError('sudo authorization failed; no files were changed')


ADMIN_WARNING = (
	'User: proceed only if the administrator is reachable. '
	'Administrator: keep an SSH connection open so you can add the new key to '
	'allowed_signers after reprovisioning.'
)


def main(argv: list[str] | None = None) -> int:
	args = build_parser().parse_args(argv)
	try:
		plan = build_plan(args.config, args.signer)
		print_plan(plan)
		if not sys.stdin.isatty():
			raise ValueError('Rollback requires an interactive terminal')
		print_warn(ADMIN_WARNING)
		if not ask_yes_no('Continue with these rollback candidates?'):
			print_info('Rollback cancelled; no files were changed.')
			return 0
		_authorize_with_sudo()
		# Rebuild the preview after authorization. If any path, file status or
		# relevant metadata changed, stop and require a fresh human review.
		current = build_plan(args.config, args.signer)
		if current != plan:
			print_warn('The rollback plan changed after confirmation. Review this new plan and run again.')
			print_plan(current)
			return 1
		print_info('sudo authorization accepted; continuing as the original user.')
		apply_candidates(current)
		optional = next((item for item in current.items if item.status == 'optional'), None)
		if optional is not None:
			if ask_yes_no('Permanenten Key löschen?'):
				delete_permanent_key(current, optional)
			else:
				print_note('Permanent key pair retained.')
		# A retry needs this file to rebuild the plan, even if the failure
		# happened during the final, separately confirmed key removal.
		for item in current.items:
			if item.path == current.config_path and item.status == 'candidate':
				_unlink_file(item.path, _require_file_signature(item))
				print_note(f'Removed {csi_path(str(item.path))}')
		print_info('Rollback completed.')
		return 0
	except (OSError, ValueError, error_base) as exc:
		print_error(f'Rollback failed: {str(exc.__class__.__name__)}, {exc}')
		return 1
	except Exception as exc:
		# Some checked-filesystem policy errors come from sdv-sec-util rather than
		# this package's exception hierarchy. Keep those failures user-readable.
		print_error(f'Rollback failed: {str(exc.__class__.__name__)}, {exc}')
		return 1
	except KeyboardInterrupt:
		print_error('Rollback interrupted; inspect the preview paths for partial removal.')
		return 130


if __name__ == '__main__':
	raise SystemExit(main())
