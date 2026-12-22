"""Audit one commit: clean clone, image build, every check. Run it inside WSL:

    wsl -d Ubuntu -- /home/hello/dfenv/bin/python run_audit.py COMMIT [--only NAME ...]

Each part has its own containers, held to spec §2, and the parts run one after another: checks
side by side overload the machine. Logs go to `band-work/checks/audit-COMMIT/`.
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
STAGE = "stage-3"
EARLIER = {1: "exposure-audit:9504f96368a4", 2: "exposure-audit-2:a02fb6b6dc73"}   # accepted
# name -> (pytest arguments, containers it needs)
PARTS = {
    "contract": (["test_contract.py", "test_domain.py", "test_ecosystems.py"], 1),
    "requirements": (["test_requirements.py", "-s"], 1),
    "past": (["test_past.py"], 2),
    "state": (["test_state.py"], 2),
    "fuzz-a": (["test_fuzz.py", "-k", "random_run and not across and not from and (0 or 1 or 2 or 3)"], 1),
    "fuzz-b": (["test_fuzz.py", "-k", "random_run and not across and not from and not (0 or 1 or 2 or 3)"], 1),
    "fuzz-import": (["test_fuzz.py", "-k", "across_import"], 2),
    "fuzz-kill": (["test_fuzz.py", "-k", "across_kills"], 1),
    "upgrade-1": (["test_fuzz.py", "-k", "from_stage_1"], 2),
    "upgrade-2": (["test_fuzz.py", "-k", "from_stage_2"], 2),
    "dashboard": (["test_dashboard.py"], 1),
    "load-spread": (["test_load.py", "-s", "-k", "spread"], 1),
    "load-dense": (["test_load.py", "-s", "-k", "dense"], 1),
    "load-history": (["test_history.py", "-s", "-k", "whole"], 1),
    "chains-none": (["test_history.py", "-s", "-k", "chains and none"], 1),
    "chains-long": (["test_history.py", "-s", "-k", "chains and long"], 1),
}


def run(*command, **options) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True, **options).stdout


class Containers:
    """The containers of this run, stopped by the exact ids it started."""

    def __init__(self, image: str):
        self.image, self.ids, self.port = image, [], PORT

    def start(self, image: str | None = None) -> tuple[str, str]:
        self.port += 1
        name = run("docker", "run", "-d", "--cpus", "2", "--memory", "3g", "-e", "PORT=8080",
                   "-p", f"127.0.0.1:{self.port}:8080", image or self.image).strip()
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
        for stage, old in EARLIER.items():
            if name in (f"upgrade-{stage}", "past"):
                command += [f"--stage-{stage}-url", containers.start(old)[1]]
        if name == "dashboard":
            command += ["--shots", str(logs / "shots")]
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
        if not args.only:
            shutil.rmtree(logs, ignore_errors=True)
        logs.mkdir(exist_ok=True)
        clone = pathlib.Path("/tmp") / f"audit-clone-{commit[:12]}"
        shutil.rmtree(clone, ignore_errors=True)
        run("git", "-c", "safe.directory=*", "clone", "-q", "--no-checkout",
            str(WORK / "result"), str(clone))
        run("git", "-C", str(clone), "checkout", "-q", commit)
        image, began = f"exposure-audit-3:{commit[:12]}", time.monotonic()
        with (logs / "build.log").open("w", encoding="utf-8") as out:
            subprocess.run(["docker", "build", "-t", image, str(clone / STAGE)], check=True,
                           stdout=out, stderr=subprocess.STDOUT)
        print(f"built {commit} in {time.monotonic() - began:.0f} s", flush=True)
        containers, fine = Containers(image), True
        for name, part in PARTS.items():
            if not args.only or name in args.only:
                fine &= play({name: part}, containers, logs)
        print("ALL PASSED" if fine else f"FAILED, see {logs}")
    finally:
        if containers:
            containers.stop()
        lock.rmdir()


if __name__ == "__main__":
    main()
