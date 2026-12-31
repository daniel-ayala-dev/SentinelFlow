"""Local background preview. Release the port on request without terminating unrelated processes."""

import time
from pathlib import Path
from threading import Thread

import uvicorn

from backend.main import app


def main():
    marker = Path(__file__).resolve().with_name(".preview-running")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8000, access_log=False))

    def watch():
        while not server.started and not server.should_exit:
            time.sleep(0.2)
        if not server.started:
            return
        marker.write_text("SentinelFlow preview", encoding="utf-8")
        while marker.exists() and not server.should_exit:
            time.sleep(0.5)
        server.should_exit = True

    Thread(target=watch, daemon=True).start()
    server.run()


if __name__ == "__main__":
    main()
