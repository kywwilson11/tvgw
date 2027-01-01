"""The container tier's fixtures: the image, one booted gateway per test module, and the stages.

Every test module here sets `pytestmark = pytest.mark.container`, and its tests are skipped unless a Docker
daemon answers. CI sets TVGW_CONTAINER_REQUIRED=1, which turns that skip into a failure: a tier that
skipped itself in CI would pass every installer change unexamined.

A module's tests are the stages of one install, in file order, on one container: a stage needs the ones
before it, so after a failure the later stages of that module are skipped and name the stage that
failed, instead of failing for its reason."""

from __future__ import annotations

import contextlib
import hashlib
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ctr  # the directory is not a package; its helpers are imported by path

_FAILED: dict[str, str] = {}  # module -> the first stage that failed in it


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "container: needs Docker; boots a systemd gateway in a container (tests/container)"
    )


def pytest_collection_modifyitems(config, items):
    here = Path(__file__).resolve().parent
    mine = [item for item in items if Path(item.path).resolve().parent == here]
    if not mine:
        return
    why = ctr.Docker().available()
    if not why:
        return
    reason = f"the container tier needs a Docker daemon ({why})"
    if os.environ.get("TVGW_CONTAINER_REQUIRED") == "1":
        raise pytest.UsageError(f"TVGW_CONTAINER_REQUIRED=1 but {reason}")
    for item in mine:
        item.add_marker(pytest.mark.skip(reason=reason))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.when == "call" and report.failed and not hasattr(report, "wasxfail"):
        _FAILED.setdefault(item.module.__name__, item.name)


def pytest_runtest_setup(item):
    failed = _FAILED.get(item.module.__name__)
    if failed is not None:
        pytest.skip(f"an earlier stage failed: {failed}")


@pytest.fixture(scope="session")
def artifacts(tmp_path_factory) -> Path:
    """Where each container's journal, installer output and captures go; CI uploads it."""
    path = Path(os.environ.get("TVGW_CONTAINER_ARTIFACTS") or tmp_path_factory.mktemp("container"))
    path.mkdir(parents=True, exist_ok=True)
    return path


@pytest.fixture(scope="session")
def docker() -> ctr.Docker:
    d = ctr.Docker()
    # a killed run's containers, recognised by the name's process id
    listing = d("ps", "--all", "--filter", f"label={ctr.LABEL}", "--format", "{{.Names}}", check=False)
    for name in ctr.stale(listing.stdout.split()):
        d("rm", "--force", "--volumes", name, check=False)
    return d


def built(docker: ctr.Docker, name: str, files: list[Path]) -> str:
    """The image the Dockerfile `files[0]` makes, tagged by what goes into it, so an unchanged one is built
    once."""
    h = hashlib.sha256()
    for path in files:
        h.update(str(path.relative_to(ctr.HERE)).encode() + b"\0" + path.read_bytes())
    tag = f"{name}:{h.hexdigest()[:12]}"
    if docker("image", "inspect", tag, check=False).returncode != 0:
        docker("build", "--tag", tag, "--file", str(files[0]), str(ctr.HERE), timeout=1800)
    return tag


@pytest.fixture(scope="session")
def image(docker) -> str:
    """TVGW_CONTAINER_IMAGE when CI built it already; otherwise built here."""
    return os.environ.get("TVGW_CONTAINER_IMAGE") or built(docker, "tvgw-container", ctr.image_files())


@contextlib.contextmanager
def booted(module: str, docker: ctr.Docker, image: str, artifacts: Path) -> Iterator[ctr.Gateway]:
    """A container of `image` for one module, once systemd has booted it. It is saved to the artifacts and
    removed when the module ends, however it ends."""
    name = ctr.container_name(module.rpartition(".")[2])
    docker(*ctr.run_argv(image, name, ctr.ROOT), timeout=300)
    gw = ctr.Gateway(docker, name, artifacts)
    try:
        state = gw.wait_booted()
        gw.keep(
            "boot.txt", f"systemd: {state}\n" + gw.sh("systemctl --failed --no-pager", check=False).stdout
        )
        yield gw
    finally:
        gw.save()
        gw.remove()


@pytest.fixture(scope="module")
def gateway(request, docker, image, artifacts) -> Iterator[ctr.Gateway]:
    """A booted gateway for one module: the checkout copied in and tvgw in its virtualenv (Gateway.prepare),
    and nothing else of tvgw."""
    with booted(request.module.__name__, docker, image, artifacts) as gw:
        gw.prepare()
        yield gw


@pytest.fixture(scope="session")
def release(docker, tmp_path_factory) -> Path:
    """The release of this checkout, as GitHub would serve it: the package for this Docker's processor, built as
    a release's is but for Debian 13's Python alone, and the installer and the hashes release.yml makes. The
    other processor's package is a few bytes, which nothing here asks for."""
    version = ctr.project_version()
    arch = docker("version", "--format", "{{.Server.Arch}}").stdout.strip()
    (other,) = {"arm64", "amd64"} - {arch}
    root = tmp_path_factory.mktemp("release")
    files = root / "download" / f"v{version}"
    files.mkdir(parents=True)
    build = {**os.environ, "TVGW_ARCH": arch, "TVGW_PYTHONS": "3.13"}
    (files / f"tvgw_{version}-1_{other}.deb").write_text("the other processor's\n", encoding="utf-8")
    for argv in (["build-deb.sh", str(files)], ["release-assets.sh", version, str(files)]):
        out = subprocess.run(
            [str(ctr.ROOT / "packaging" / argv[0]), *argv[1:]],
            env=build,
            cwd=ctr.ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=1200,
        )
        assert out.returncode == 0, f"{argv[0]}\n{(out.stdout + out.stderr)[-3000:]}"
    (root / "latest").mkdir()
    (root / "latest" / "download").symlink_to(f"../download/v{version}")
    return root


@pytest.fixture(scope="session")
def new_computer(docker, artifacts) -> Callable[[str], contextlib.AbstractContextManager[ctr.Gateway]]:
    """Boots, under a name of its own, the computer the install page starts from, with its network named as a
    Raspberry Pi's: nothing of tvgw, and none of the programs tvgw needs."""

    @contextlib.contextmanager
    def boot(name: str) -> Iterator[ctr.Gateway]:
        bare = built(docker, "tvgw-computer", ctr.image_files("bare.Dockerfile", ("image", "bare")))
        with booted(name, docker, bare, artifacts) as gw:
            gw.name_ports_as_a_pi()
            yield gw

    return boot
