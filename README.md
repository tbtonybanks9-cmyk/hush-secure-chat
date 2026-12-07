# Hush – secure chat for everyone

Create an account, search a username, chat. Messages are AES-256-GCM encrypted (ECDH/X25519 shared keys); the chat server only relays ciphertext.
Blue ticks are optional: Settings (gear icon) → Read receipts. It is reciprocal – off means you neither send nor see them.

## Run on your computer
    pip install -r requirements.txt
    python run_web.py            # opens http://127.0.0.1:8000
Open it in two windows (or a private window), create two accounts, search each other, chat.

## Put it online (Render, free)
1. Create a GitHub account and a new repository; upload all these files (keep the `web` folder).
2. On render.com: New → Blueprint (or Web Service) → connect the repo. `render.yaml` sets everything up.
3. You get `https://hush-chat-xxxx.onrender.com` – share that link with anyone.
Free-plan limits: it sleeps after 15 min idle (first visit takes ~1 min) and has NO persistent disk, so accounts are wiped on every restart/redeploy.
For permanent accounts use a paid plan with a Disk mounted at `/data` and set `DATA_DIR=/data`, or any VPS with Docker:
    docker build -t hush . && docker run -p 80:8000 -v hush-data:/data -e CHANNEL_KEY=your-secret hush

## Show it from your own laptop (no account needed)
    python run_web.py
    cloudflared tunnel --url http://localhost:8000     # prints a public https link

## Wireshark demo
Run locally and capture the loopback interface on port 5000: you only see AES ciphertext.

## Security notes
- Use HTTPS when public (Render/Cloudflare provide it) – passwords travel to the server.
- Encryption runs in the Python gateway, so whoever hosts the app could technically read plaintext; a production app would encrypt in the browser.
- Set your own `CHANNEL_KEY` environment variable when hosting.
- Built-in protections: salted PBKDF2 passwords, login lockout, sign-up and message rate limits, security headers.
