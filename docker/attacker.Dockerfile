# AIR-sec demo attacker (TЗ stage 6): the scripted attacker and the judge in one image.
# Carries the real tools for the live demo (nmap, gobuster, hydra, sqlmap, curl) plus the
# attacker/ and judge/ packages. Used only against the demo target on the isolated network.
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 curl nmap hydra sqlmap gobuster wordlists ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/attacker
COPY attacker /opt/attacker/attacker
COPY judge /opt/attacker/judge
ENV PYTHONPATH=/opt/attacker
# Idle by default; `make attack S=<n>` / `make attack-all` drive it (see the Makefile).
CMD ["sleep", "infinity"]
