#!/usr/bin/env bash
set -euo pipefail

sudo ufw status verbose > ufw_telemetry.txt
echo "[+] Captured UFW telemetry to ufw_telemetry.txt"
