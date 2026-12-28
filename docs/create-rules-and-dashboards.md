# Create rules and dashboards by hand

## Create an alert

This example alerts when a known hacking tool runs.

1. Run `nmap --version` on Kali to create a test event. It only prints the version; it scans nothing.
2. Wait about 30 seconds. In Splunk, open **Search**, choose **Last 15 minutes** and run:

   ```
   index=lab_linux sourcetype=linux_audit type=SYSCALL comm IN ("nmap","hydra","sqlmap","nikto")
   | stats count, values(comm) AS tools, max(_time) AS last_seen BY host, AUID
   | convert ctime(last_seen)
   ```

3. Choose **Save As > Alert** and set:

   | Setting | Value |
   |---|---|
   | Title | `Lab - Hacking tool used` |
   | Permissions | Shared in App |
   | Alert type | Scheduled, Run on Cron Schedule |
   | Time range | Last 5 minutes |
   | Cron expression | `*/5 * * * *` |
   | Trigger when | Number of results is greater than 0 |
   | Throttle | 30 minutes |
   | Action | Add to Triggered Alerts, Medium |

4. Run `nmap --version` again, wait for the next 5-minute mark, then check **Activity > Triggered Alerts**.

## Create a dashboard

1. Search for:

   ```
   index=lab_linux sourcetype=linux_audit type=EXECVE | timechart span=10m count
   ```

2. Open **Visualization** and choose **Column Chart**.
3. Choose **Save As > New Dashboard**, name it `My Lab Dashboard` and pick **Classic Dashboards**.
4. Add a second panel by saving this search to the same dashboard:

   ```
   index=lab_linux sourcetype=linux_audit type=SYSCALL key=user_cmd | top limit=10 comm
   ```

5. Choose **Edit > Add Input > Time**, then set each panel's time range to **Shared Time Picker**.

## Practice

Write a rule that alerts when someone runs `useradd`, then compare it with "New user or admin" in the [rules file](../apps/lab_detections/local/savedsearches.conf).
