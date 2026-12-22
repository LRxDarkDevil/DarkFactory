"""Audit one commit: clean clone, image build, every check. Run it inside WSL:

    wsl -d Ubuntu -- /home/hello/dfenv/bin/python run_audit.py COMMIT [--only NAME ...]

Each part has its own containers, held to spec §2, so the parts run side by side. The load
checks come after them, one at a time, since they measure time. Logs go to `band-work/checks/audit-COMMIT/`.
The shared `RUNNING` folder is held throughout.
"""
from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
WORK = HERE.parents[2]
PORT = 18200
# name -> (pytest arguments, containers it needs)
SIDE_BY_SIDE = {
    "contract": (["test_contract.py", "test_domain.py"], 1),
    "state": (["test_state.py"], 2),
    "fuzz-a": (["test_fuzz.py", "-k", "random_run and not across and (0 or 1 or 2 or 3)"], 1),
    "fuzz-b": (["test_fuzz.py", "-k", "random_run and not across and not (0 or 1 or 2 or 3)"], 1),
    "fuzz-import": (["test_fuzz.py", "-k", "across_import"], 2),
    "fuzz-kill": (["test_fuzz.py", "-k", "across_kills"], 1),
}
LAST = {"load-spread": (["test_load.py", "-s", "-k", "spread"], 1),
        "load-dense": (["test_load.py", "-s", "-k", "dense"], 1)}


def run(*command, **options) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True, **options).stdout


class Containers:
    """The containers of this run, stopped by the exact ids it started."""

    def __init__(self, image: str):
        self.image, self.ids, self.port = image, [], PORT

    def start(self) -> tuple[str, str]:
        self.port += 1
        name = run("docker", "run", "-d", "--cpus", "2", "--memory", "3g", "-e", "PORT=8080",
                   "-p", f"127.0.0.1:{self.port}:8080", self.image).strip()
        self.ids.append(name)
        return name, f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self.ids:
            subprocess.run(["docker", "rm", "-f", "-v", *self.ids], check=False,
                           capture_output=True)
        self.ids = []


def play(parts: dict, containers: Containers, logs: pathlib.Path) -> bool:
    """Run `parts` at the same time. Returns whether all passed."""
    running = {}
    for name, (arguments, count) in parts.items():
        started = [containers.start() for _ in range(count)]
        command = [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                   "--tb=short", "--durations=3", "--url", started[0][1],
                   "--container", started[0][0]]
        command += ["--other-url", started[1][1]] if count > 1 else []
        log = (logs / f"{name}.log").open("w", encoding="utf-8")
        running[name] = subprocess.Popen(command + arguments, cwd=HERE, stdout=log,
                                         stderr=subprocess.STDOUT), time.monotonic(), started[0][0]
    fine = True
    for name, (process, began, container) in running.items():
        passed = process.wait() == 0
        fine &= passed
        with (logs / f"{name}.docker.log").open("w", encoding="utf-8") as out:
            subprocess.run(["docker", "logs", "--tail", "200", container], check=False,
                           stdout=out, stderr=subprocess.STDOUT)
        last = (logs / f"{name}.log").read_text(encoding="utf-8").strip().splitlines()[-1]
        print(f"{'ok  ' if passed else 'FAIL'} {name:12} {last}  "
              f"[{time.monotonic() - began:.0f} s]", flush=True)
    containers.stop()
    return fine


def main() -> None:
    ask = argparse.ArgumentParser()
    ask.add_argument("commit")
    ask.add_argument("--only", nargs="*", help="run only these parts")
    args = ask.parse_args()
    lock = WORK / "checks" / "RUNNING"
    try:
        lock.mkdir()
    except FileExistsError:
        raise SystemExit("another seat holds checks/RUNNING: try again later") from None
    containers = None
    try:
        commit = run("git", "-c", "safe.directory=*", "-C", str(WORK / "result"), "rev-parse",
                     "--verify", args.commit + "^{commit}").strip()
        logs = WORK / "checks" / f"audit-{commit[:12]}"
        shutil.rmtree(logs, ignore_errors=True)
        logs.mkdir()
        clone = pathlib.Path("/tmp") / f"audit-clone-{commit[:12]}"
        shutil.rmtree(clone, ignore_errors=True)
        run("git", "-c", "safe.directory=*", "clone", "-q", "--no-checkout",
            str(WORK / "result"), str(clone))
        run("git", "-C", str(clone), "checkout", "-q", commit)
        image, began = f"exposure-audit:{commit[:12]}", time.monotonic()
        with (logs / "build.log").open("w", encoding="utf-8") as out:
            subprocess.run(["docker", "build", "-t", image, str(clone / "stage-1")], check=True,
                           stdout=out, stderr=subprocess.STDOUT)
        print(f"built {commit} in {time.monotonic() - began:.0f} s", flush=True)
        containers, fine = Containers(image), True
        for group in (SIDE_BY_SIDE, *({name: part} for name, part in LAST.items())):
            parts = {k: v for k, v in group.items() if not args.only or k in args.only}
            fine &= play(parts, containers, logs)
        print("ALL PASSED" if fine else f"FAILED, see {logs}")
    finally:
        if containers:
            containers.stop()
        lock.rmdir()


if __name__ == "__main__":
    main()
