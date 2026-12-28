import pytest

from sdv.org.cert.common.file_access import open_input, publish


def test_private_key_requires_private_mode(tmp_path):
    key = tmp_path / 'key'
    key.write_bytes(b'example')
    key.chmod(0o644)
    with pytest.raises(PermissionError):
        open_input(key, private=True)
    key.chmod(0o600)
    with open_input(key, private=True) as stream:
        assert stream.read() == b'example'


def test_reject_writable_or_symlinked_directory(tmp_path):
    directory = tmp_path / 'config'
    directory.mkdir()
    link = tmp_path / 'alias'
    link.symlink_to(directory, target_is_directory=True)
    with pytest.raises(OSError):
        publish(link / 'settings', b'data')
    directory.chmod(0o775)
    with pytest.raises(PermissionError):
        publish(directory / 'settings', b'data')
    assert not list(directory.iterdir())
