# Kali Splunk home lab

A small detection lab on one Kali Linux VM. Splunk Enterprise collects Kali's own logs, five scheduled alerts look for common attack behaviour, and a dashboard shows the results.

**For lab machines only.** The test script creates failed logins and a temporary account on purpose.

## Screenshots

The data comes from the lab's own rule tests.

**Dashboard: logins, sudo use and triggered alerts**

![Lab Overview dashboard with login counts, sudo use and five triggered alerts](screenshots/dashboard-top.jpg)

**Dashboard: account changes, file changes and daily data volume**

![Lower half of the dashboard with account changes, cron changes and data indexed per day](screenshots/dashboard-bottom.jpg)

**The five detection rules, all enabled**

![Splunk Alerts page listing five enabled Lab rules](screenshots/alert-rules.jpg)

**SSH brute force search finding the six test logins**

![Search result showing six failed SSH logins from one address](screenshots/ssh-brute-force-search.jpg)

## How it works

```
sshd, sudo, useradd ──> rsyslog ──> auth.log, syslog ──┐
commands, file changes ──> auditd ──> audit.log ───────┼──> Splunk index lab_linux ──> 5 alerts ──> dashboard
Apache, nginx (if installed) ──> access and error logs ┘
```

| Source | Sourcetype |
|---|---|
| `/var/log/auth.log` | `linux_secure` |
| `/var/log/syslog` | `syslog` |
| `/var/log/audit/audit.log` | `linux_audit` |
| Apache and nginx access logs | `access_combined` |
| Apache error log | `apache_error` |

The index keeps up to 5 GB or 30 days.

## Detection rules

Each rule runs every 5 minutes. The searches are in [savedsearches.conf](apps/lab_detections/local/savedsearches.conf).

| Alert | Fires when | MITRE ATT&CK | Severity |
|---|---|---|---|
| SSH brute force | 5 or more failed logins from one address in 10 minutes | T1110 | High |
| SSH login after brute force | A login succeeds after 5 or more failures from the same address within 15 minutes | T1110, T1078 | Critical |
| Sudo misuse | 3 or more wrong sudo passwords, or a user who isn't allowed to use sudo | T1548.003 | High |
| New user or admin | An account is created, or a user joins an admin group | T1136.001, T1098 | High |
| Login or schedule tampering | SSH keys, SSH settings, sudo rules or cron jobs change | T1098.004, T1548.003, T1053.003 | High |

All five fired when tested in the original lab.

## Install

You need Kali Linux (64-bit), an account with sudo, and a `~/.ssh` folder. Download the Splunk Enterprise `.deb` and its SHA-512 from splunk.com, then run these from the repository folder:

```bash
sudo bash scripts/01-install-splunk.sh ~/Downloads/<splunk>.deb <sha512>
sudo bash scripts/02-setup-logs.sh
sudo bash scripts/03-install-detections.sh
```

Splunk opens at `http://<kali-ip>:8000`, and the dashboard is under **Apps > Lab Detections**.

These scripts are tidied versions of the ones used to build the lab, with paths and usernames made generic. They pass a syntax check but have not been run on a fresh VM, so take a VM snapshot first.

### What changes on the machine

- Installs Splunk, `rsyslog` and `auditd`; may upgrade `libaudit1` and `libaudit-common`
- Uses the traditional rsyslog timestamp, which Splunk's built-in parsers expect
- Sets `log_group = adm` for auditd (the original file is kept as `auditd.conf.orig`) and adds audit rules
- Adds the `splunk` user to the `adm` group so it can read logs

## Test the rules

For the two SSH rules, make six failed logins from another machine (with a made-up username, for example), then log in normally. For the other three:

```bash
sudo bash scripts/04-test-detections.sh
```

It enters three wrong sudo passwords, briefly creates a locked account and a comment-only cron file, then removes both. Allow up to 10 minutes for the alerts.

## Lessons learned

- **Check audit volume early.** A desktop panel widget that ran a command every second produced about 770 MB of audit logs a day, over the 500 MB trial limit. Running it once a minute cut idle volume to about 16 MB a day.
- **Alerts need the right license.** The Splunk trial lasts 60 days. The free license that follows has no scheduled alerts; a developer license does.

## Build your own

See [Create rules and dashboards by hand](docs/create-rules-and-dashboards.md).
