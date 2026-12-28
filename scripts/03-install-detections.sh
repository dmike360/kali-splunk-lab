#!/bin/bash
# Install the lab_detections app: five alerts and the Lab Overview dashboard.
# Usage: sudo bash scripts/03-install-detections.sh
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
die(){ echo "STOPPED: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo"
SRC=$(cd "$(dirname "$0")/.." && pwd)/apps/lab_detections; DST=/opt/splunk/etc/apps/lab_detections
[ -f "$SRC/local/savedsearches.conf" ] || die "rules not found"
[ ! -e $DST ] || die "lab_detections is already installed"
cp -r "$SRC" $DST
chown -R splunk:splunk $DST
runuser -u splunk -- /opt/splunk/bin/splunk btool check
n=$(runuser -u splunk -- /opt/splunk/bin/splunk btool savedsearches list --app=lab_detections | grep -c '^\[Lab - ')
echo "Rules found by Splunk: $n"
[ "$n" = 5 ] || die "expected 5 rules"
systemctl restart Splunkd
echo "Splunkd: $(systemctl is-active Splunkd)"
echo "DETECTIONS INSTALLED"
