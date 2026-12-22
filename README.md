# HoneyCam AI

A fake, weak IoT camera (honeypot) that records attackers, on a virtual Raspberry Pi style board,
with a live 3D dashboard and an AI analyst. University IoT Security project.

![Dashboard](docs/screenshots/3-ai-verdict-1366.png)

## Run
1. Start Docker Desktop.
2. First time only: copy `.env.example` to `.env`, fill in the keys (both are optional), then `docker compose --profile attack build`.
3. Double click `demo.cmd` and choose `1`, or run `docker compose up -d` and open http://127.0.0.1:5000.

After the first build it starts without internet. Then the AI Shell uses static replies, the verdict text
comes from the rules. Telegram alerts are an optional feature, off by default (`TELEGRAM_ENABLED=1` in `.env`).

## What you see
| Part | Real source |
|---|---|
| 3D board | the state of the gpiozero pins inside the honeypot container |
| Attacker terminal | the recorded commands and replies |
| AI verdict | fixed rules decide severity and MITRE ATT&CK techniques, the LLM only writes the text |
| Bottom line | Connected, Logged in, Commands, Analysed, Blocked, all from stored events |

| Part | Pin | Meaning |
|---|---|---|
| Green LED | GPIO17 (pin 11) | honeypot online |
| Amber LED | GPIO27 (pin 13) | someone is connected, blinks during login attempts |
| Red LED | GPIO22 (pin 15) | attacker logged in over SSH or Telnet (a web login lights it for 4 s) |
| Buzzer | GPIO24 (pin 18) | login, download attempt, stolen key used |
| Block button | GPIO25 (pin 22) | blocks a logged-in SSH/Telnet attacker first, then the most recent one |
| OLED (simulated) | GPIO2, GPIO3 (pins 3, 5) | status, attacker IP, verdict |

Also on the page:
- `Enable sound`: beeps and short spoken alerts, with an English voice installed on the computer (works offline).
- `Incident report` on the verdict card: a printable A4 report from the stored events. Its firewall rule is only
  a suggestion, it is never applied.
- A mobile browser is shown as a phone with a wireless link, every other attacker as a laptop with a cable.

A web session ends 8 seconds after its last sign of life. The open pages `/live` and `/cloud` send a keep-alive every 3 seconds.

## Attack it
- `docker compose run --rm bot`: botnet-style attack from 172.31.0.50
- `docker compose run --rm attacker`: a shell on 172.31.0.60, then `ssh admin@camera -p 2222` (password `admin`)
- Web page: http://127.0.0.1:8080 (`admin` / `admin`)
- Honeytoken: `cat /mnt/mtd/Config/cloud.conf` in the camera shell, then use that account on http://127.0.0.1:8080/cloud

## Safety
- No attacker input is ever executed: the shell is a Python emulator (`honeypot/app/fakeshell.py`).
- The honeypot has no internet, no API keys and no Docker socket, runs without root on a read-only filesystem.
  The dashboard shows the live result of the internet check, repeated every minute.
- The honeypot accepts no commands from outside: it fetches them from the dashboard (long poll, shared token).
- The dashboard is published on 127.0.0.1 only and refuses requests from other websites and from the honeypot.
- LLM answers are checked. An answer that plays the attack down, adds a technique or contains a link is dropped.

## Honest limits
- The board is a simulation of the hardware, not an emulation of the Raspberry Pi processor. The gpiozero code is
  real and runs on virtual pins (`GPIOZERO_PIN_FACTORY=mock`). It was not tested on a physical board. The OLED has no I2C driver.
- Blocking happens inside the honeypot program, not in a firewall. A restart of the honeypot clears the block list.
- The attacks come from the lab network. The bot is our own script and copies the behaviour of Mirai.
- Phones and the laptop's own browser reach the camera through Docker, so they all show the same address
  (172.30.0.1 or similar). Blocking one of them blocks all of them, until `Unblock all`.
- Bot or human is a simple rule based on the typing pause. With too little data it says unknown.

## Files
- `honeypot/app/hardware.py` pins, display, block · `control.py` commands from the dashboard
- `dashboard/app/analyst.py` rules and LLM check · `dashboard/app/static/scene.js` 3D board
- `dashboard/app/static/vendor/` Three.js 0.188.0 (MIT), stored locally so the page needs no internet
- Useful: `docker compose logs -f honeypot` · `docker compose down` · `docker compose down -v` (wipes all data)
