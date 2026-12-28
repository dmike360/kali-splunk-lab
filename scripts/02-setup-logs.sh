#!/bin/bash
# Collect this machine's own logs into the local Splunk (index: lab_linux).
# Usage: sudo bash scripts/02-setup-logs.sh
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive
die(){ echo "STOPPED: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo"
[ -x /opt/splunk/bin/splunk ] || die "Splunk not found"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LAB_USER=${SUDO_USER:-}
[ -n "$LAB_USER" ] && [ "$LAB_USER" != root ] || die "run with sudo from your normal account"
LAB_HOME=$(getent passwd "$LAB_USER" | cut -d: -f6)
[ -d "$LAB_HOME/.ssh" ] || die "$LAB_HOME/.ssh not found; create it first so it can be watched"
A=/opt/splunk/etc/apps/lab_linux_inputs
[ ! -e $A ] || die "lab_linux_inputs is already installed"

echo "== 1. Packages"
apt-get update -q
sim=$(apt-get -s install --no-install-recommends rsyslog auditd)
up=$(echo "$sim" | awk '$1=="Inst" && $3 ~ /^\[/ {print $2}' | sort | xargs)
case "$up" in ""|"libaudit-common"|"libaudit1"|"libaudit-common libaudit1") ;; *) die "would upgrade other packages: $up";; esac
if echo "$sim" | grep -q '^Remv'; then die "would remove packages"; fi
apt-get install -y --no-install-recommends rsyslog auditd

echo "== 2. rsyslog: timestamp format Splunk's built-in parsers expect"
install -m 644 "$ROOT/config/00-splunk-lab.conf" /etc/rsyslog.d/00-splunk-lab.conf
rsyslogd -N1
systemctl enable rsyslog
systemctl restart rsyslog

echo "== 3. auditd: log group and rules"
[ -e /etc/audit/auditd.conf.orig ] || cp -a /etc/audit/auditd.conf /etc/audit/auditd.conf.orig
sed -i 's/^log_group *=.*/log_group = adm/' /etc/audit/auditd.conf
grep -q '^log_group = adm' /etc/audit/auditd.conf || die "could not set log_group"
sed "s|@LAB_HOME@|$LAB_HOME|" "$ROOT/config/50-splunk-lab.rules" > /etc/audit/rules.d/50-splunk-lab.rules
install -d -m 750 -o root -g adm /var/log/audit
systemctl enable auditd
if systemctl is-active --quiet auditd; then auditctl --signal stop; sleep 3; fi
systemctl start auditd
augenrules --load >/dev/null
auditctl -l

echo "== 4. Splunk: read access, index and inputs"
usermod -aG adm splunk
cp -r "$ROOT/apps/lab_linux_inputs" $A
chown -R splunk:splunk $A
runuser -u splunk -- /opt/splunk/bin/splunk btool check
systemctl restart Splunkd

echo "== 5. Check"
for s in rsyslog auditd Splunkd; do echo "$s: $(systemctl is-active $s)"; done
logger -p auth.notice -t splunklab "setup test event"
for f in /var/log/auth.log /var/log/syslog /var/log/audit/audit.log; do
  runuser -u splunk -- test -r $f && echo "readable by splunk: $f" || echo "NOT READABLE: $f"
done
echo "LOG SETUP FINISHED"
