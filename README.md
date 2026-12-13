# Splunk Basics Lab: Investigating a Web Attack

A hands-on walkthrough of the **Splunk Basics** lab. I use Splunk Enterprise to explore web and firewall logs, find a single attacker, and work out what they did, step by step with screenshots.

> The attacker's IP address and a few counts are redacted (yellow boxes) in the screenshots. In the queries below the attacker is written as `ATTACKER_IP`.

**Author:** Himanshu Singh · [GitHub](https://github.com/Linuxarch445)

---

## What I learned

- Navigating Splunk Enterprise: **Search & Reporting**, the search bar, time range, timeline and field sidebar
- Searching with `index`, `sourcetype` and field filters
- Using SPL commands: `table`, `stats`, `timechart`, `sort`, `head`, `reverse`
- Spotting suspicious behaviour from **user agents**, **paths** and **status codes**
- Identifying common attacks in logs: SQL injection, path traversal, open redirect, web shell and C2 traffic

## Dataset at a glance

| Sourcetype | Events | Share |
|---|---|---|
| `web_traffic` | 17,172 | 91.6% |
| `firewall_logs` | 1,572 | 8.4% |
| **Total in `index=main`** | **18,744** | |

---

## Part 1: Getting started

### Step 1: Open Search & Reporting
From the Splunk Enterprise home page, open the **Search & Reporting** app.

![Splunk apps list](1000148974.png)

### Step 2: Set up the search
Type `index=main` in the search bar (1), open the time picker (2) and choose **All time** (3) so the whole dataset is searched.

![Search page and time range](1000148971.png)

### Step 3: See which data is available
Running `index=main` returns 18,744 events. Clicking the `sourcetype` field shows two values: `web_traffic` and `firewall_logs`.

![Sourcetypes in index=main](1000148973.png)

### Step 4: Understand the interface
`index=main sourcetype=web_traffic` returns 17,172 events. The numbers mark the main parts of the screen: (1) search bar, (2) time range and search button, (3) timeline, (4) selected fields, (5) interesting fields, (6) event details with every field of one event.

![Events view with annotations](1000148975.png)

---

## Part 2: Exploring the web traffic

### Step 5: Traffic over time
`index=main sourcetype=web_traffic | timechart span=1d count` draws traffic per day. Most days look normal, but five consecutive days stand out.

![Timechart visualization](1000148976.png)

### Step 6: Confirm the spike with numbers
Sorting the daily counts shows the same story. Normal days sit around 500, while the busiest days reach 2,012, 1,755, 1,637 and 1,617 events.

`... | timechart span=1d count | sort by count | reverse`

![Daily counts sorted, highest first](1000148977.png)

`... | timechart span=1d count | sort by count`

![Daily counts sorted, lowest first](1000148978.png)

### Step 7: Look at the most requested paths
The `path` field has 23 values. Normal pages such as `/index.html`, `/blog` and `/shop` dominate, but some odd entries appear: `/item.php?id=1 AND SLEEP(5)--` and `/download?file=../../etc/passwd`.

![Top values of path](1000148979.png)

### Step 8: Look at the user agents
The `user_agent` field has 11 values. Three are real browsers (iPhone Safari, Chrome on Windows, Safari on Mac). The rest are tools: `Wget`, `zgrab`, `curl`, `Go-http-client`, `python-requests`, and two attack tools, **`Havij`** (Automated SQL Injection) and **`sqlmap`**.

![Top values of user_agent](1000148980.png)

---

## Part 3: Finding the attacker

### Step 9: Filter out normal browsers
Removing every browser user agent leaves 7,876 events:

`index=main sourcetype=web_traffic user_agent!=*Mozilla* user_agent!=*Chrome* user_agent!=*Safari* user_agent!=*Firefox*`

Clicking `client_ip` shows **1 value for 100% of these events**, so one IP is behind all of them.

![Non-browser traffic and client_ip](1000148981.png)

### Step 10: Compare IPs
Across all web traffic, one `client_ip` has **7,876 events (45.865%)**. Every other IP has only 2 to 3 events.

![Top client_ip values](1000148982.png)

### Step 11: Confirm with stats
`... | stats count by client_ip | sort -count | head 5` returns a single row with a count of **7,876**.

![stats count by client_ip](1000148983.png)

---

## Part 4: What the attacker did

### Step 12: Reconnaissance for sensitive files
Probing for secrets and config files, mostly blocked (401, 403, 404). 1,444 events.

```spl
sourcetype=web_traffic client_ip="ATTACKER_IP" AND path IN ("/.env", "/*phpinfo*", "/.git*") | table _time, path, user_agent, status
```

![Sensitive file probing](1000148984.png)

### Step 13: SQL injection
`sqlmap` and `Havij` requests with time-based payloads (`AND SLEEP(5)--`). 1,960 events. Some return 500 or 504 errors, which shows the payloads reached the database layer.

```spl
sourcetype=web_traffic client_ip="ATTACKER_IP" AND user_agent IN ("*sqlmap*", "*Havij*") | table _time, path, status
```

![SQL injection attempts](1000148986.png)

### Step 14: Path traversal and open redirect
1,291 events using `../../` in paths and `redirect=` parameters (for example `/download?file=../../etc/passwd` and `/?redirect=http://evil.site`).

```spl
sourcetype=web_traffic client_ip="ATTACKER_IP" AND path="*..*" OR path="*redirect*"
```

![Path traversal and redirect events](1000148987.png)

Grouping by path shows the redirect payload was used 633 times:

```spl
sourcetype=web_traffic client_ip="ATTACKER_IP" AND path="*..\/..\/*" OR path="*redirect*" | stats count by path
```

![Count by path](1000148985.png)

### Step 15: Web shell and malware
Requests to `/shell.php?cmd=` run by a user agent named *Webshell Runner*, with commands like `whoami` and `chmod +x bunnylock.bin`, followed by a request for `bunnylock.bin` itself. 1,092 events.

```spl
sourcetype=web_traffic client_ip="ATTACKER_IP" AND path IN ("*bunnylock.bin*", "*shell.php?cmd=*") | table _time, path, user_agent, status
```

![Web shell and bunnylock.bin](1000148988.png)

### Step 16: Download of backup and log archives
The attacker repeatedly requests `/logs.tar.gz` using several different tools. 347 events.

```spl
sourcetype=web_traffic client_ip="ATTACKER_IP" AND path IN ("*backup.zip*", "*logs.tar.gz*") | table _time path, user_agent
```

![Archive download attempts](1000148990.png)

---

## Part 5: Firewall logs

### Step 17: C2 communication
The internal host `10.10.1.5` made 285 allowed TCP connections to the attacker's server on port **8080**, each tagged `C2_CONTACT`. This suggests the host was compromised and calling back to a command-and-control server.

```spl
sourcetype=firewall_logs src_ip="10.10.1.5" AND dest_ip="ATTACKER_IP" AND action="ALLOWED" | table _time, action, protocol, src_ip, dest_ip, dest_port, reason
```

![Firewall C2 connections](1000148991.png)

### Step 18: How much data left the network
Adding up `bytes_transferred` for the same allowed connections measures the data volume sent out (the number is redacted in the screenshot).

```spl
sourcetype=firewall_logs src_ip="10.10.1.5" AND dest_ip="ATTACKER_IP" AND action="ALLOWED" | stats sum(bytes_transferred) by src_ip
```

![Total bytes transferred](1000148989.png)

---

## Summary of findings

| Finding | Evidence |
|---|---|
| One IP is responsible for 7,876 web events | `client_ip` top values, `stats count by client_ip` |
| Automated attack tools in use | `sqlmap`, `Havij`, `zgrab`, `curl`, `Wget`, `Go-http-client`, `python-requests` |
| Sensitive file probing | `/.env`, `/.git/config`, `/phpinfo.php` |
| SQL injection | `AND SLEEP(5)--` payloads on `/item.php` and `/search.php` |
| Path traversal and open redirect | `../../etc/passwd`, `redirect=http://evil.site` |
| Web shell and malware | `/shell.php?cmd=...`, `bunnylock.bin` |
| Compromised host talking to C2 | 285 allowed connections from `10.10.1.5` to port 8080 |

## Tools used

Splunk Enterprise · Search & Reporting · SPL

## Disclaimer

This is a training lab with sample data. All investigation was done in a safe lab environment.
