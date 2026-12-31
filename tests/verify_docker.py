"""Exercise the local Docker image without writing any data to the user's stack."""

import os
import secrets
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify():
    project = "sentinelflow-test-" + secrets.token_hex(6)
    env = {
        **os.environ,
        "AGENT_TOKEN": secrets.token_hex(32),
        "POSTGRES_PASSWORD": secrets.token_hex(32),
        "GRAFANA_ADMIN_PASSWORD": secrets.token_hex(32),
        "COMPOSE_PROFILES": "",
        "OLLAMA_MODEL": "",
    }
    command = [
        "docker",
        "--context",
        "desktop-linux",
        "compose",
        "-p",
        project,
        "-f",
        "compose.yaml",
        "-f",
        "tests/compose.isolated.yaml",
    ]

    def compose(*args, stdin=None):
        subprocess.run([*command, *args], cwd=ROOT, env=env, input=stdin, check=True)

    compose("config", "--quiet")
    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "120", "api")
        compose("exec", "-T", "api", "python", "-", stdin=(ROOT / "tests/compose_smoke.py").read_bytes())
    finally:
        # Only this invocation's randomly named test containers and network.
        compose("down", "--timeout", "8")


if __name__ == "__main__":
    verify()
