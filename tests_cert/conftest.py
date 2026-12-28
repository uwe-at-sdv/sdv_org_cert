import os

import pytest


@pytest.fixture(scope="session", autouse=True)
def protected_fixture_files():
    """Create configuration fixtures with deployment permissions on shared developer machines."""
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)
