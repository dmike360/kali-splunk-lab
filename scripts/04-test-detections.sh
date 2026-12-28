#!/bin/bash
# Trigger the sudo, new-user and tampering rules, then clean up.
# Usage: sudo bash scripts/04-test-detections.sh   (lab machines only)
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
LAB_USER=${SUDO_USER:-}
U=labtest_tmp; C=/etc/cron.d/lab-detection-test
[ "$(id -u)" = 0 ] || { echo "STOPPED: run with sudo" >&2; exit 1; }
[ -n "$LAB_USER" ] && [ "$LAB_USER" != root ] || { echo "STOPPED: run with sudo from your normal account" >&2; exit 1; }
if id $U >/dev/null 2>&1 || [ -e $C ]; then echo "STOPPED: $U or $C already exists" >&2; exit 1; fi
cleanup(){ rm -f $C; if id $U >/dev/null 2>&1; then userdel $U; fi; }
trap cleanup EXIT

echo "1. Three wrong sudo passwords as $LAB_USER"
printf 'wrong1\nwrong2\nwrong3\n' | runuser -u "$LAB_USER" -- sudo -k -S -p '' true 2>&1 | tail -1 || true

echo "2. Temporary locked account, briefly in the sudo group"
useradd -M -s /usr/sbin/nologin $U
usermod -aG sudo $U
sleep 2

echo "3. Cron file containing only a comment"
echo "# lab detection test, runs nothing" > $C
sleep 2

cleanup; trap - EXIT
id $U >/dev/null 2>&1 && echo "WARNING: $U still exists" || echo "account removed"
[ -e $C ] && echo "WARNING: $C still exists" || echo "cron file removed"
echo "TESTS FINISHED at $(date +%T)"
