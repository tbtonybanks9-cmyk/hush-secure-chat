"""Run Hush on your own computer:  python run_web.py   (then open http://127.0.0.1:8000)
Anyone can create an account on the page. Press Ctrl+C to stop.
"""
import os
import socket
import sys
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
REQUIRED = ["common.py", "server.py", "web_gateway.py", "app.py", os.path.join("web", "index.html")]
missing = [f for f in REQUIRED if not os.path.exists(os.path.join(HERE, f))]
if missing:
    sys.exit("Missing files in " + HERE + ":\n  " + "\n  ".join(missing) +
             "\nPut all project files in this folder (index.html goes inside a folder named 'web').")


def busy(port):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


for p in (5000, 8000):
    if busy(p):
        sys.exit(f"\nPort {p} is already in use - an old copy of the chat is probably still running.\n"
                 "Close the other terminal windows running this project (or run: taskkill /F /IM python.exe) and try again.\n")

import threading  # noqa: E402

threading.Timer(1.5, lambda: webbrowser.open_new("http://127.0.0.1:8000")).start()
import app  # noqa: E402

try:
    app.main()
except KeyboardInterrupt:
    pass