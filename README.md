# Kali Splunk home lab

A small security monitoring lab that runs on one Kali Linux VM. Splunk Enterprise collects the VM's own logs, five scheduled alerts look for common attack behaviour, and a dashboard shows the results.

I built it to practise the full detection cycle: collect logs, write a rule, simulate the behaviour, confirm the alert and investigate it.

**For lab machines only.** The test script creates failed logins and a temporary account on purpose.

## Contents

- [What the lab covers](#what-the-lab-covers)
- [Screenshots](#screenshots)
- [Lab environment](#lab-environment)
- [How it works](#how-it-works)
- [Detection rules](#detection-rules)
- [Dashboard](#dashboard)
- [Install](#install)
- [Test the rules](#test-the-rules)
- [Investigate an alert](#investigate-an-alert)
- [Troubleshooting](#troubleshooting)
- [Lessons learned](#lessons-learned)
- [Limits and next steps](#limits-and-next-steps)
- [Repository layout](#repository-layout)

## What the lab covers

- **Installation:** Splunk Enterprise as a systemd service, running as its own `splunk` user
- **Log collection:** `rsyslog` for logins and system messages, `auditd` for commands and sensitive file changes
- **Parsing:** a dedicated index, sourcetypes and timestamp settings
- **Detection:** five SPL searches mapped to MITRE ATT&CK, scheduled as alerts
- **Testing:** simulated behaviour for every rule, with cleanup
- **Visualization:** a 12-panel dashboard with a shared time picker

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

## Lab environment

| Part | Used in this lab |
|---|---|
| Virtualization | VMware Fusion, NAT network |
| VM | 2 CPU cores, 4 GB RAM, 120 GB disk |
| Operating system | Kali Linux Rolling 2026.3, 64-bit |
| Splunk Enterprise | 10.9.0.3, trial license |
| auditd | 4.2.2 |
| rsyslog | 8.2612 |
| SSH test source | The host computer, over the VM network |

4 GB of RAM works but is tight. Give the VM more if you can.

## How it works

```
sshd, sudo, useradd ──> rsyslog ──> auth.log, syslog ──┐
commands, file changes ──> auditd ──> audit.log ───────┼──> Splunk index lab_linux ──> 5 alerts ──> dashboard
Apache, nginx (if installed) ──> access and error logs ┘
```

### Log sources

| Source | Sourcetype | What it shows |
|---|---|---|
| `/var/log/auth.log` | `linux_secure` | SSH logins, sudo use, account changes |
| `/var/log/syslog` | `syslog` | Service and system messages |
| `/var/log/audit/audit.log` | `linux_audit` | Commands run and sensitive files changed |
| Apache and nginx access logs | `access_combined` | Web requests |
| Apache error log | `apache_error` | Web server errors |

The web logs are ready for later use; no rule reads them yet. The index keeps up to 5 GB or 30 days, whichever comes first.

### Audit rules

Each audit rule has a key, so a search can pick out one kind of activity.

| Key | Records |
|---|---|
| `user_cmd` | Commands run by people who logged in, including through sudo |
| `identity` | Changes to `/etc/passwd`, `/etc/shadow` and `/etc/group` |
| `sudoers` | Changes to `/etc/sudoers` and `/etc/sudoers.d` |
| `sshd_config` | Changes to the SSH server settings |
| `ssh_keys` | Changes in the lab user's `~/.ssh` folder |
| `cron` | Changes to `/etc/cron.d` and `/var/spool/cron` |

`user_cmd` only covers accounts with a login ID of 1000 or higher. This leaves out background services, and it still credits a command to the person who logged in after they switch to root.

### Parsing choices

- `rsyslog` writes the traditional timestamp (`Dec 26 12:27:36`), which Splunk's built-in Linux parsers expect.
- Audit events hold their time as seconds since 1970, inside `msg=audit(...)`. [props.conf](apps/lab_linux_inputs/local/props.conf) tells Splunk where to find it and keeps each line as one event.
- The `splunk` user reads the logs through membership of the `adm` group, so Splunk doesn't run as root.

## Detection rules

Each rule runs every 5 minutes. The searches are in [savedsearches.conf](apps/lab_detections/local/savedsearches.conf).

| Alert | Fires when | MITRE ATT&CK | Severity |
|---|---|---|---|
| SSH brute force | 5 or more failed logins from one address in 10 minutes | T1110 | High |
| SSH login after brute force | A login succeeds after 5 or more failures from the same address within 15 minutes | T1110, T1078 | Critical |
| Sudo misuse | 3 or more wrong sudo passwords, or a user who isn't allowed to use sudo | T1548.003 | High |
| New user or admin | An account is created, or a user joins an admin group | T1136.001, T1098 | High |
| Login or schedule tampering | SSH keys, SSH settings, sudo rules or cron jobs change | T1098.004, T1548.003, T1053.003 | High |

### Scheduling

- **Staggered starts:** the rules start one minute apart, so a small VM never runs all five searches at once.
- **One-minute delay:** each search stops one minute before the current time, giving late events a chance to arrive.
- **Throttling:** the SSH rules stay quiet for 30 minutes after firing for the same address (and user, for the login rule), and the sudo rule for 15 minutes per user. The other two report every match.

### Example 1: SSH brute force

```
index=lab_linux sourcetype=linux_secure "Failed" "from" "ssh2"
| rex "sshd[^:]*:\s+Failed \S+ for (?:invalid user )?(?<ssh_user>.*?) from (?<src_ip>\S+) port"
| where isnotnull(src_ip)
| stats count AS failures, dc(ssh_user) AS users_tried, values(ssh_user) AS users, min(_time) AS first_seen, max(_time) AS last_seen BY host, src_ip
| where failures >= 5
| convert ctime(first_seen) ctime(last_seen)
```

1. The first line finds failed SSH logins in the login log.
2. `rex` pulls out the username and source address. It also handles usernames that don't exist, which SSH logs as `invalid user`.
3. `stats` counts failures per source address and lists the usernames tried. One username suggests password guessing; many suggest password spraying.
4. `where` keeps only addresses with 5 or more failures.

### Example 2: SSH login after brute force

This is the most serious rule, because it suggests the guessing worked.

```
index=lab_linux sourcetype=linux_secure ("Failed" OR "Accepted") "from" "ssh2"
| rex "sshd[^:]*:\s+(?<action>Failed|Accepted) (?<method>\S+) for (?:invalid user )?(?<ssh_user>.*?) from (?<src_ip>\S+) port"
| where isnotnull(src_ip)
| eval is_fail=if(action="Failed",1,0)
| sort 0 _time
| streamstats time_window=15m sum(is_fail) AS failures_before BY host, src_ip
| where action="Accepted" AND failures_before >= 5
| table _time, host, src_ip, ssh_user, method, failures_before
```

`streamstats` moves through the logins in time order and keeps a running count of failures from each address over the last 15 minutes. The rule fires when a successful login arrives while that count is 5 or more.

### Likely false alarms

| Alert | Harmless cause | How to tell |
|---|---|---|
| SSH brute force | A script or app using an old password | One known address and one real username |
| SSH login after brute force | Someone mistyping their password, then getting it right | Known address, usual user and time |
| Sudo misuse | Mistyped password | One burst, followed by normal use |
| New user or admin | Installing software that adds a service account | A package was installed at the same time |
| Login or schedule tampering | System updates or your own configuration work | The program is a package manager or an editor you were using |

## Dashboard

**Lab Overview** has 12 panels. All but the last follow the time picker.

| Row | Panels |
|---|---|
| Totals | Successful SSH logins, failed SSH logins, sudo commands, wrong sudo passwords, alerts triggered |
| Activity | SSH logins over time, triggered alerts with severity |
| Who and where | SSH activity by source address, recent sudo use |
| Changes | Account changes; SSH key, sudo and cron file changes |
| Data use | Data indexed per day over the last 14 days, by sourcetype |

The last panel helps you stay under the trial's 500 MB daily limit.

## Install

You need Kali Linux (64-bit), an account with sudo, and a `~/.ssh` folder.

These scripts are tidied versions of the ones used to build the lab, with paths and usernames made generic. They pass a syntax check but have not been run on a fresh VM, so **take a VM snapshot first**.

1. Download the Splunk Enterprise `.deb` and copy its SHA-512 from splunk.com.
2. Get this repository:

   ```bash
   git clone https://github.com/dmike360/kali-splunk-lab.git
   cd kali-splunk-lab
   ```

3. Install Splunk. The script checks the download against the SHA-512, then asks you to accept the license and choose an admin login:

   ```bash
   sudo bash scripts/01-install-splunk.sh ~/Downloads/<splunk>.deb <sha512>
   ```

4. Set up log collection:

   ```bash
   sudo bash scripts/02-setup-logs.sh
   ```

5. Install the rules and dashboard:

   ```bash
   sudo bash scripts/03-install-detections.sh
   ```

6. Open `http://<kali-ip>:8000` and sign in. The dashboard is under **Apps > Lab Detections**.

To check that logs are arriving, run this search over the last 15 minutes:

```
index=lab_linux | stats count BY sourcetype
```

You should see `linux_audit`, `linux_secure` and `syslog`.

### What changes on the machine

- Installs Splunk, `rsyslog` and `auditd`; may upgrade `libaudit1` and `libaudit-common`
- Uses the traditional rsyslog timestamp
- Sets `log_group = adm` for auditd (the original file is kept as `auditd.conf.orig`) and adds audit rules
- Adds the `splunk` user to the `adm` group so it can read logs
- Starts Splunk at boot

The Splunk web page uses plain HTTP, so keep the VM on a private network.

## Test the rules

**SSH rules:** from another machine, make six failed logins (with a made-up username, for example), then log in normally.

**Other three rules:** run this on Kali from your normal account:

```bash
sudo bash scripts/04-test-detections.sh
```

| Step | What the script does | Rule it triggers |
|---|---|---|
| 1 | Enters three wrong sudo passwords | Sudo misuse |
| 2 | Creates a locked account, `labtest_tmp`, and adds it to the `sudo` group | New user or admin |
| 3 | Creates a cron file containing only a comment | Login or schedule tampering |
| 4 | Removes the account and the cron file | |

Allow up to 10 minutes, then check **Activity > Triggered Alerts**.

### Results from the original lab

All five rules fired. Times are from the test on 26 December 2026.

| Activity | Time | Alert | Fired at |
|---|---|---|---|
| Six failed SSH logins | 12:23:55 to 12:24:10 | SSH brute force | 12:30:01 |
| Successful login afterwards | 12:24:46 | SSH login after brute force | 12:26:01 |
| Three wrong sudo passwords | 12:27:36 | Sudo misuse | 12:32:00 |
| Account created and added to `sudo` | 12:27:36 | New user or admin | 12:33:00 |
| Cron file created, then removed | 12:27:38 to 12:27:40 | Login or schedule tampering | 12:29:01 |

Each alert took between about 1 and 6 minutes, depending on where the activity fell in the 5-minute schedule.

These are the matching lines in `auth.log`, shortened and with the hostname and username changed:

```
Dec 26 12:27:36 kali sudo: kali : 3 incorrect password attempts ; TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/true
Dec 26 12:27:36 kali useradd[119934]: new user: name=labtest_tmp, UID=1002, GID=1002, shell=/usr/sbin/nologin
Dec 26 12:27:36 kali usermod[119939]: add 'labtest_tmp' to group 'sudo'
```

## Investigate an alert

Here is one way to work through **SSH login after brute force**:

1. **Who and where?** Note `src_ip`, `ssh_user` and `method` in the alert. Do you recognize the address?
2. **How did it build up?** List every login attempt from that address:

   ```
   index=lab_linux sourcetype=linux_secure "sshd" "<src_ip>" | sort _time | table _time, _raw
   ```

3. **What happened after the login?** Set the time range to start at the login, then list the programs that user ran:

   ```
   index=lab_linux sourcetype=linux_audit type=SYSCALL key=user_cmd AUID="<ssh_user>"
   | sort _time | table _time, comm, exe
   ```

4. **Did they try to stay?** Check the dashboard for new accounts and for changed SSH keys, sudo rules and cron jobs.
5. **Decide.** If it's an attack, block the address, end the session, change the password, and remove any keys or accounts that were added.

## Troubleshooting

| Problem | Check |
|---|---|
| Nothing in `lab_linux` | Run `systemctl status Splunkd rsyslog auditd`; all three should be active |
| No audit events | Run `sudo auditctl -l`; the six keys above should be listed |
| Splunk can't read a log | Run `id splunk`; the groups should include `adm`. Restart Splunk after changing groups |
| Alert didn't fire | Wait for the next 5-minute run, then check whether the rule is throttled from an earlier test |
| Daily data is too high | Find the noisiest program: `index=lab_linux sourcetype=linux_audit type=SYSCALL \| top comm` |

## Lessons learned

- **Check audit volume early.** A desktop panel widget that ran a command every second produced about 770 MB of audit logs a day, over the 500 MB trial limit. Running it once a minute cut idle volume to about 16 MB a day.
- **Settle the timestamp format first.** Matching the format Splunk's built-in parsers expect avoided writing custom parsing for the login and system logs.
- **Test every rule with real activity.** A search that looks right only proves itself when the behaviour happens and the alert appears.
- **Alerts need the right license.** The Splunk trial lasts 60 days. The free license that follows has no scheduled alerts; a developer license does.

## Limits and next steps

**Limits**

- The lab monitors one machine, and Splunk runs on that same machine. An attacker with root access could change the logs.
- Thresholds suit a quiet lab. A busy network would need tuning.
- A slow attack that stays under 5 failures in 10 minutes won't trigger the brute force rule.
- Alerts appear only inside Splunk; none are sent by email or chat.

**Ideas for later**

- Add rules for web attacks, using the Apache and nginx logs
- Add a second VM as the attacker or as another log source
- Detect hacking tools being run; the [guide](docs/create-rules-and-dashboards.md) builds this rule step by step
- Practise with a public attack dataset

## Repository layout

| Path | Contents |
|---|---|
| [`apps/lab_linux_inputs`](apps/lab_linux_inputs) | Splunk app: index, log inputs and parsing |
| [`apps/lab_detections`](apps/lab_detections) | Splunk app: five alerts and the dashboard |
| [`config`](config) | rsyslog and audit settings |
| [`scripts`](scripts) | Install and test scripts, numbered in order |
| [`docs`](docs) | [Create rules and dashboards by hand](docs/create-rules-and-dashboards.md) |
| [`screenshots`](screenshots) | Images used on this page |
