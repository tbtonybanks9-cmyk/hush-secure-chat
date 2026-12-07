"""Hush - one process that runs everything (chat server + web page). Used for hosting and for local runs.

  python app.py                 -> http://127.0.0.1:8000   (only this computer)
  PORT=10000 python app.py      -> listens on 0.0.0.0:$PORT (what hosting platforms expect)

Environment variables (all optional):
  PORT         web port (hosting platforms set this; also switches to listening on all interfaces)
  HOST         address to listen on (default 127.0.0.1 locally, 0.0.0.0 when PORT is set)
  CHANNEL_KEY  secret passphrase for the encrypted gateway<->server channel (set your own when hosting!)
  DATA_DIR     where users.json / pubs.json are stored (point it at a persistent disk when hosting)
  CHAT_PORT    internal chat-server port (default 5000, never exposed publicly)
"""
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)

import server       # noqa: E402
import web_gateway  # noqa: E402
from common import derive_channel_key  # noqa: E402


def main():
    on_host = "PORT" in os.environ
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0" if on_host else "127.0.0.1")
    chat_port = int(os.environ.get("CHAT_PORT", "5000"))
    passphrase = os.environ.get("CHANNEL_KEY", "class-demo-passphrase")
    if on_host and passphrase == "class-demo-passphrase":
        print("WARNING: set the CHANNEL_KEY environment variable to your own secret passphrase.")

    threading.Thread(target=server.serve, args=("127.0.0.1", chat_port, derive_channel_key(passphrase)),
                     daemon=True).start()
    time.sleep(0.5)
    print(f"Accounts are stored in: {server.DATA_DIR}")
    web_gateway.run(host, port, "127.0.0.1", chat_port, passphrase)


if __name__ == "__main__":
    main()
