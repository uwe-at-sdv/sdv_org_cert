from __future__ import annotations

import contextlib
import io
import os
import stat
from pathlib import Path

import pytest

from sdv.org.cert.tools import rollback_provisioning as rollback


def make_plan(tmp_path: Path, *, optional: bool = True) -> rollback.rollback_plan:
	config_path = tmp_path / 'config_signed_by_neoguul_0123456789abcdef.toml'
	config_path.touch(mode=0o600)
	items = [
		rollback.rollback_item('Remove generated client config', config_path, 'candidate',
							   signature=rollback._stat_signature(config_path.lstat())),
		rollback.rollback_item('Retain shared state', tmp_path / 'provisioning-state.json', 'retain'),
	]
	if optional:
		items.append(rollback.rollback_item('Optional permanent key pair', tmp_path / 'id_perm_sdv_org_cert', 'optional'))
	return rollback.rollback_plan(config_path, 'neoguul_0123456789abcdef', 'uwe', 'gilgamesh',
								  tuple(items), ('No files have been changed.',))


def install_tty(monkeypatch, answers: list[str]) -> None:
	class TtyInput(io.StringIO):
		def isatty(self) -> bool:
			return True

	monkeypatch.setattr(rollback.sys, 'stdin', TtyInput('\n'.join(answers) + '\n'))


def fake_checked_directory(parent: Path):
	"""Provide a held dirfd while leaving path-policy tests to file_access."""
	@contextlib.contextmanager
	def checked(path: Path):
		assert path == parent
		fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
		class Directory:
			def _descriptor(self) -> int:
				return fd
		try:
			yield Directory()
		finally:
			os.close(fd)
	return checked


def test_signer_selection_requires_unique_match(tmp_path):
	first = tmp_path / 'config_signed_by_neoguul_0123456789abcdef.toml'
	first.touch()
	assert rollback.config_for_signer('neoguul', tmp_path) == first
	second = tmp_path / 'config_signed_by_neoguul_fedcba9876543210.toml'
	second.touch()
	with pytest.raises(ValueError, match='Ambiguous signer'):
		rollback.config_for_signer('neoguul', tmp_path)


def test_file_status_preserves_symlink_foreign_owner_and_writable_file(tmp_path):
	target = tmp_path / 'target'
	target.write_text('content')
	link = tmp_path / 'link'
	link.symlink_to(target)
	assert rollback._file_status(link, expected_owner=os.geteuid())[0] == 'preserve'
	assert rollback._file_status(target, expected_owner=os.geteuid() + 1)[0] == 'preserve'
	target.chmod(0o622)
	assert rollback._file_status(target, expected_owner=os.geteuid())[0] == 'preserve'


def test_preview_prints_candidate_optional_and_retain_sections(tmp_path, capsys):
	rollback.print_plan(make_plan(tmp_path))
	output = capsys.readouterr().out
	assert 'Candidates:' in output
	assert 'Optional:' in output
	assert 'Retain:' in output
	assert output.index('Candidates:') < output.index('Optional:') < output.index('Retain:')


def test_initial_no_exits_without_sudo_or_changes(tmp_path, monkeypatch, capsys):
	plan = make_plan(tmp_path)
	monkeypatch.setattr(rollback, 'build_plan', lambda *_: plan)
	monkeypatch.setattr(rollback, '_authorize_with_sudo', lambda: pytest.fail('sudo called'))
	monkeypatch.setattr(rollback, 'apply_candidates', lambda _: pytest.fail('changes applied'))
	install_tty(monkeypatch, ['n'])
	assert rollback.main(['--config', str(plan.config_path)]) == 0
	output = capsys.readouterr().out
	assert 'Rollback cancelled' in output
	assert output.index('User: proceed only if') < output.index('Continue with these rollback candidates?')


def test_changed_plan_after_sudo_stops_before_removal(tmp_path, monkeypatch):
	first = make_plan(tmp_path)
	changed = rollback.rollback_plan(first.config_path, first.signer_id, first.account, first.device,
									 first.items[:-1], first.notes)
	plans = iter((first, changed))
	monkeypatch.setattr(rollback, 'build_plan', lambda *_: next(plans))
	monkeypatch.setattr(rollback, '_authorize_with_sudo', lambda: None)
	monkeypatch.setattr(rollback, 'apply_candidates', lambda _: pytest.fail('changes applied'))
	install_tty(monkeypatch, ['y'])
	assert rollback.main(['--config', str(first.config_path)]) == 1


@pytest.mark.parametrize(('key_answer', 'expect_delete'), [('n', False), ('y', True)])
def test_permanent_key_gets_its_own_final_confirmation(
	tmp_path, monkeypatch, key_answer: str, expect_delete: bool,
) -> None:
	plan = make_plan(tmp_path)
	monkeypatch.setattr(rollback, 'build_plan', lambda *_: plan)
	monkeypatch.setattr(rollback, '_authorize_with_sudo', lambda: None)
	monkeypatch.setattr(rollback, 'checked_directory', fake_checked_directory(tmp_path))
	deleted: list[rollback.rollback_item] = []
	monkeypatch.setattr(rollback, 'delete_permanent_key', lambda _, item: deleted.append(item))
	install_tty(monkeypatch, ['y', key_answer])
	assert rollback.main(['--config', str(plan.config_path)]) == 0
	assert bool(deleted) is expect_delete


def test_unlink_file_uses_held_parent_descriptor(tmp_path, monkeypatch):
	path = tmp_path / 'managed'
	path.write_text('managed')
	path.chmod(0o600)
	monkeypatch.setattr(rollback, 'checked_directory', fake_checked_directory(tmp_path))
	rollback._unlink_file(path, rollback._stat_signature(path.lstat()))
	assert not path.exists()


def test_unlink_file_rejects_changed_entry(tmp_path, monkeypatch):
	path = tmp_path / 'managed'
	path.write_text('old')
	path.chmod(0o600)
	expected = rollback._stat_signature(path.lstat())
	path.write_text('changed')
	monkeypatch.setattr(rollback, 'checked_directory', fake_checked_directory(tmp_path))
	with pytest.raises(ValueError, match='changed after preview'):
		rollback._unlink_file(path, expected)
	assert path.read_text() == 'changed'


def test_empty_directory_removal_is_nonrecursive(tmp_path, monkeypatch):
	directory = tmp_path / 'config.d'
	directory.mkdir(mode=0o700)
	monkeypatch.setattr(rollback, 'checked_directory', fake_checked_directory(tmp_path))
	item = rollback.rollback_item('Remove empty directory', directory, 'candidate')
	rollback._remove_empty_directory(item)
	assert not directory.exists()


def test_nonempty_directory_is_preserved(tmp_path, monkeypatch):
	directory = tmp_path / 'config.d'
	directory.mkdir(mode=0o700)
	(directory / 'other.conf').write_text('keep')
	monkeypatch.setattr(rollback, 'checked_directory', fake_checked_directory(tmp_path))
	item = rollback.rollback_item('Remove empty directory', directory, 'candidate')
	with pytest.raises(ValueError, match='no longer empty'):
		rollback._remove_empty_directory(item)
	assert (directory / 'other.conf').read_text() == 'keep'


def test_include_removal_preserves_other_ssh_config(monkeypatch, tmp_path):
	ssh_config = tmp_path / 'config'
	fragment = tmp_path / 'config.d' / 'sdv-org-cert-via_neoguul.conf'
	ssh_config.write_text(f'Include ~/.ssh/config.d/{fragment.name}\nHost work\n  User uwe\n')
	ssh_config.chmod(0o600)
	content = ssh_config.read_bytes()
	item = rollback.rollback_item('remove include', ssh_config, 'candidate',
								  signature=rollback._stat_signature(ssh_config.lstat()))
	monkeypatch.setattr(rollback, 'open_input', lambda _: io.BytesIO(content))
	monkeypatch.setattr(rollback, 'publish',
						lambda path, data, **kwargs: path.write_bytes(data))
	rollback._remove_include_line(item, fragment)
	assert ssh_config.read_text() == 'Host work\n  User uwe\n'


def test_other_config_references(monkeypatch, tmp_path):
	from types import SimpleNamespace
	selected = tmp_path / 'config_signed_by_one_0123456789abcdef.toml'
	other = tmp_path / 'config_signed_by_two_fedcba9876543210.toml'
	selected.touch()
	other.touch()
	target = tmp_path / 'root-ca-shared.crt'
	monkeypatch.setattr(rollback, '_read_managed_file', lambda *_: b'managed')
	role = SimpleNamespace(path_to_private_key='private', path_to_public_key='public', path_to_certificate='cert')
	cfg = SimpleNamespace(path_to_root_certificate=str(target), path_to_sign_key='perm', principals={'admin': role})
	monkeypatch.setattr(rollback.config, 'from_toml', lambda _: cfg)
	for referenced in (target, Path('perm'), Path('private'), Path('public'), Path('cert')):
		assert rollback._other_config_uses_path(selected, tmp_path, referenced) == f'also referenced by {other.name}'
	assert rollback._other_config_uses_path(selected, tmp_path, Path('other-cert')) is None


def test_permanent_key_is_optional_only_without_other_config_reference(monkeypatch, tmp_path):
	key = tmp_path / 'id_ed25519_uwe_gilgamesh_perm_sdv_org_cert'
	key.write_text('private')
	key.chmod(0o600)
	public_key = Path(str(key) + '.pub')
	public_key.write_text('public')
	public_key.chmod(0o600)
	selected = tmp_path / 'config_signed_by_one_0123456789abcdef.toml'
	monkeypatch.setattr(rollback, '_other_config_uses_path', lambda *_: None)
	assert rollback._permanent_key_item(selected, tmp_path, key, os.geteuid()).status == 'optional'
	monkeypatch.setattr(rollback, '_other_config_uses_path', lambda *_: 'also referenced by config_signed_by_two.toml')
	item = rollback._permanent_key_item(selected, tmp_path, key, os.geteuid())
	assert item.status == 'retain'
	assert 'also referenced by' in item.detail

def test_failed_removal_keeps_config_for_retry(tmp_path, monkeypatch):
	from dataclasses import replace
	plan = make_plan(tmp_path, optional=False)
	cert = tmp_path / 'cert.pub'
	cert.touch(mode=0o600)
	item = rollback.rollback_item('Remove certificate', cert, 'candidate',
								  signature=rollback._stat_signature(cert.lstat()))
	plan = replace(plan, items=(*plan.items, item))
	monkeypatch.setattr(rollback, 'build_plan', lambda *_: plan)
	monkeypatch.setattr(rollback, '_authorize_with_sudo', lambda: None)
	monkeypatch.setattr(rollback, 'checked_directory', fake_checked_directory(tmp_path))
	unlink = rollback._unlink_file
	def fail_on_cert(path, signature):
		if path == cert:
			raise PermissionError('simulated failure')
		unlink(path, signature)
	monkeypatch.setattr(rollback, '_unlink_file', fail_on_cert)
	args = ['--config', str(plan.config_path)]
	install_tty(monkeypatch, ['y'])
	assert rollback.main(args) == 1
	assert plan.config_path.exists()

	monkeypatch.setattr(rollback, '_unlink_file', unlink)
	install_tty(monkeypatch, ['y'])
	assert rollback.main(args) == 0
	assert not cert.exists()
	assert not plan.config_path.exists()
