# Lab attacker: real attack tools + a botnet-style script. Lives on the "attacknet"
# network: it can reach the honeypot, but NOT the dashboard and NOT the internet.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client inetutils-telnet nmap curl \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir paramiko==3.5.1

WORKDIR /lab
COPY bot.py .
ENV PYTHONUNBUFFERED=1
CMD ["bash"]
