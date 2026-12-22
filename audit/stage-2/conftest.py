"""Options and fixtures of the audit suite."""
import pytest

import compare_loss  # noqa: F401  pylint: disable=unused-import  # puts world_2 on the path
from kit import Service


def pytest_addoption(parser):
    parser.addoption("--url", required=True, help="the service under test")
    parser.addoption("--container", help="its container in WSL, for the restart checks")
    parser.addoption("--other-url", help="a second, separate copy, for export and import")


@pytest.fixture(scope="session")
def connection(request):
    return Service(request.config.getoption("--url"), request.config.getoption("--container"))


@pytest.fixture
def s(connection):
    """The service, freshly reset with the small fleet."""
    connection.reset()
    return connection


@pytest.fixture
def killable(s):
    if not s.container:
        pytest.skip("needs --container")
    return s


@pytest.fixture
def other(request):
    url = request.config.getoption("--other-url")
    if not url:
        pytest.skip("needs --other-url")
    copy = Service(url)
    copy.reset()
    return copy
