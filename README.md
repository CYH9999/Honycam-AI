# HoneyCam AI

A fake, weak IoT camera (honeypot) that records attackers, plus a live dashboard.

## Run
1. Copy `.env.example` to `.env` and fill in `TELEGRAM_BOT_TOKEN` (optional).
2. `docker compose up -d --build`
3. Dashboard: http://127.0.0.1:5000

## Attack it (from the same laptop)
- SSH:    `ssh admin@127.0.0.1 -p 2222`   (password `admin`)
- Telnet: `telnet 127.0.0.1 2323`
- Web:    http://127.0.0.1:8080

## Lab attackers (separate network, real traffic)
- `docker compose run --rm bot`       botnet-style attack (scan, Telnet/SSH brute force, Mirai commands)
- `docker compose run --rm attacker`  shell with ssh / telnet / nmap / curl; target host name: `camera`
  e.g. `telnet camera 2323` · `ssh admin@camera -p 2222` · `nmap -p 2222,2323,8080 camera`

## Safety
- No attacker input is ever executed: the shell is a Python emulator (`honeypot/app/fakeshell.py`).
- The honeypot container has no internet: `entrypoint.sh` allows outbound traffic only to the
  internal `172.30.0.0/24` network, then drops root. The dashboard shows the live result of this check.
- The honeypot holds no API keys; read-only filesystem, all capabilities dropped, memory/CPU/PID limits.
- The dashboard is published on 127.0.0.1 only.

## Useful
- `docker compose logs -f honeypot` · `docker compose down` · `docker compose down -v` (wipe all data)
