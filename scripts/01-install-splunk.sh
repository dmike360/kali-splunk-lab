#!/bin/bash
# Install Splunk Enterprise from a .deb you downloaded from splunk.com.
# Usage: sudo bash scripts/01-install-splunk.sh <splunk.deb> <sha512 from splunk.com>
# You accept the license and choose the admin login yourself.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die(){ echo "STOPPED: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo"
[ $# = 2 ] || die "usage: $0 <splunk.deb> <sha512>"
DEB=$(readlink -f "$1"); SUM=$2; SP=/opt/splunk/bin/splunk
echo "Checking the file..."
echo "$SUM  $DEB" | sha512sum -c --quiet || die "checksum does not match"
if ! dpkg-query -W -f='${db:Status-Status}' splunk 2>/dev/null | grep -qx installed; then dpkg -i "$DEB"; fi
id splunk >/dev/null 2>&1 || useradd -r -m -d /opt/splunk -s /bin/bash splunk
chown -R splunk:splunk /opt/splunk
if [ ! -f /etc/systemd/system/Splunkd.service ]; then
  echo; echo ">>> Read and accept the license, then choose an admin username and password."
  runuser -u splunk -- $SP start
  runuser -u splunk -- $SP stop
  $SP enable boot-start -systemd-managed 1 -user splunk
fi
systemctl daemon-reload
systemctl start Splunkd
echo "INSTALL FINISHED: http://$(hostname -I | awk '{print $1}'):8000"
