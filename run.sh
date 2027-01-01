#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 replay.py
docker compose run --rm -T manager >output/wazuh.txt 2>&1 || {
  tail -n 20 output/wazuh.txt
  exit 1
}
python3 verify.py
python3 views.py
