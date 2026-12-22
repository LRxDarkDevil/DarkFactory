"""Options and fixtures of the audit suite."""
import pytest

import compare_loss  # noqa: F401  pylint: disable=unused-import  # puts world_3 on the path
from kit import Service


def pytest_addoption(parser):
    parser.addoption("--url", required=True, help="the service under test")
    parser.addoption("--container", help="its container in WSL, for the restart checks")
    parser.addoption("--stage-1-url", help="a stage 1 service, for the upgrade checks")
    parser.addoption("--stage-2-url", help="a stage 2 service, for the upgrade checks")
    parser.addoption("--shots", help="the folder for the dashboard's screenshots")
    parser.addoption("--other-url", help="a second, separate copy, for export and import")


@pytest.fixture(scope="session")
def connection(request):
    return Service(request.config.getoption("--url"), request.config.getoption("--container"))


@pytest.fixture
def s(connection, request):
    """The service, freshly reset with the small fleet. The checks carried over from stage 1
    use no ecosystem, and see answers as stage 1 gave them."""
    connection.reset()
    connection.stage_1_view = request.module.__name__ in ("test_domain", "test_state")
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
    copy.stage_1_view = request.module.__name__ == "test_state"
    return copy


def earlier(request, stage):
    url = request.config.getoption(f"--stage-{stage}-url")
    if not url:
        pytest.skip(f"needs --stage-{stage}-url")
    old = Service(url)
    old.reset()
    return old


@pytest.fixture
def stage_1(request):
    return earlier(request, 1)


@pytest.fixture
def stage_2(request):
    return earlier(request, 2)
