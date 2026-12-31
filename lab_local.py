"""Launch the API with an explicitly requested local agent and an ephemeral token."""

import os
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

import uvicorn


def main():
    os.chdir(Path(__file__).resolve().parent)
    # Set a per-run credential. It is passed via environment, never printed or written.
    os.environ["AGENT_TOKEN"] = secrets.token_urlsafe(32)
    from backend.main import create_app

    server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=8000, access_log=False))
    process = None

    def launch():
        nonlocal process
        while not server.started and not server.should_exit:
            time.sleep(0.2)
        if server.started and not server.should_exit:
            process = subprocess.Popen([sys.executable, "agent.py", "--host", "local-host"])

    thread = threading.Thread(target=launch, daemon=True)
    thread.start()
    try:
        server.run()
    finally:
        server.should_exit = True
        thread.join(timeout=2)
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    main()
