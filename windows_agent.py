"""Single-instance control for the Windows agent in this project folder."""

import argparse
import sys
import time
from contextlib import nullcontext
from pathlib import Path

import agent
import windows_memory
from windows_feed import WindowsFeed
from windows_investigation import prepare_decoys

ROOT = Path(__file__).resolve().parent


def run(
    stop=False,
    metrics_only=False,
    security=False,
    no_events=False,
    behavior=False,
    sampled=False,
    investigate=False,
    setup_canary=False,
    enable_audit=False,
):
    import msvcrt

    investigate = investigate or setup_canary or enable_audit
    behavior = behavior or investigate

    signal = ROOT / ".local-agent.stop"
    sampling = ROOT / ".local-agent.sampled"
    with (ROOT / ".local-agent.lock").open("a+b") as lock:
        # Windows releases this byte-range lock even if the agent exits abruptly.
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno != 13:
                raise
            if stop:
                signal.touch()
                print("Stop requested for the local SentinelFlow agent.")
                return 0
            if not (behavior and sampling.exists()):
                print("The local SentinelFlow agent is already running.")
                return 0
            # Explicitly switching this project's sampled agent to the full reader.
            print("Switching from sampling to Windows process events.")
            signal.touch()
            deadline = time.monotonic() + 15
            while True:
                time.sleep(0.25)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as retry:
                    if retry.errno != 13:
                        raise
                    if time.monotonic() >= deadline:
                        print("Agent is still stopping. Retry after it exits.", file=sys.stderr)
                        return 1
        if stop:
            print("The local SentinelFlow agent is already stopped.")
            return 0
        signal.unlink(missing_ok=True)
        sampling.unlink(missing_ok=True)
        try:
            if sampled:
                sampling.touch()
            if setup_canary:
                prepare_decoys()
            inspection = {}
            if investigate:
                target = agent.docker_target(ROOT / ".env")
                if not target[1]:
                    raise ValueError("Local API token required")
                inspection = {"target": target, "setup": setup_canary or enable_audit}
            reader = (
                nullcontext()
                if metrics_only or no_events
                else WindowsFeed(security or behavior, behavior or sampled, **inspection)
            )
            with reader as feed:
                return agent.main(
                    ["--docker-local", "--host", "local-host"],
                    stop_requested=signal.exists,
                    memory_reader=None if metrics_only else windows_memory.profile,
                    windows_feed=feed,
                )
        except KeyboardInterrupt:
            return 0
        finally:
            sampling.unlink(missing_ok=True)
            signal.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument(
        "--enable-audit",
        action="store_true",
        help="Enable file auditing with UAC for the existing SentinelFlow decoys",
    )
    options.add_argument(
        "--investigate", action="store_true", help="Inspect programs and listen for decoy reads"
    )
    options.add_argument(
        "--setup-canary",
        action="store_true",
        help="First run only, create decoys and enable successful file auditing with UAC",
    )
    options.add_argument(
        "--sampled", action="store_true", help="Sample visible programs without a UAC request"
    )
    options.add_argument(
        "--behavior", action="store_true", help="Read Security, process starts and startup changes"
    )
    options.add_argument("--stop", action="store_true")
    options.add_argument("--metrics-only", action="store_true", help="Skip process and event diagnostics")
    options.add_argument("--no-events", action="store_true", help="Memory and metrics only")
    options.add_argument(
        "--security", action="store_true", help="Ask Windows for a separate Security reader if needed"
    )
    sys.exit(run(**vars(parser.parse_args())))
