# Incident Report: Account Compromise and Data Theft over DNS

> Training exercise. All hosts, accounts and data are simulated.

| | |
|---|---|
| Evidence | `captures/attack.pcap` (1,621 packets, 86 seconds) |
| Severity | Critical |
| Affected account | `jsmith` |
| Affected service | Web application on TCP 18080 |

## Summary

An attacker scanned the host, found a web application, and guessed the password for
`jsmith` on the 14th attempt. Three seconds later a client began contacting
`/api/v1/status` at regular intervals. While that continued, 1,072 bytes of customer
records left the network hidden in DNS queries. The records were recovered from the
capture.

## Timeline

Times are seconds from the start of the capture.

| Time | Frames | Event |
|---|---|---|
| 5.0 to 8.1 | 101–358 | Scan of TCP ports 18000–18119. Only 18080 was open |
| 11.1 to 16.4 | 389–612 | 14 logins as `jsmith`: 13 failed, and the last succeeded |
| 19.4 to 83.2 | 620–1561 | 22 beacon requests |
| 29.4 to 44.2 | 763–1032 | 36 DNS queries carrying encoded data |

## Findings

### 1. Port scan (T1046, medium)

Filter: `tcp.flags.syn==1 && tcp.flags.ack==0`

One source sent SYN packets to 120 ports in about 3 seconds. 119 ports replied with
RST, meaning closed. Port 18080 replied with SYN-ACK in frame 170, meaning open.

The detector reports 121 ports because the same source also made normal HTTPS
connections to 18443.

![Port scan](screenshots/01-port-scan.jpg)

### 2. Password guessing that succeeded (T1110, critical)

Filter: `urlencoded-form || http.response.code == 401`

There were 13 `401 Unauthorized` responses, spaced about 0.4 seconds apart. The
request in frame 607 received `200 OK` in frame 612. The User-Agent was
`python-requests/2.31`, which points to a script rather than a person.

![Password guessing](screenshots/02-brute-force.jpg)

### 3. Passwords sent in cleartext (T1040, high)

Filter: `urlencoded-form.key contains "pass"`

All 14 of these logins used plain HTTP, so anyone able to capture the traffic could
read the password. The user's own logins went over TLS 1.3 on port 18443, where only
the server name (`intranet.corp.example`) was readable. The password is left out of
this report.

### 4. Beacon (T1071.001, high)

Filter: `http.request.uri contains "/api/v1/status"`

There were 22 requests with an average gap of 3.04 seconds. The gaps varied by only
6.3% (standard deviation divided by mean), which is far steadier than a person
browsing. The User-Agent, `Mozilla/4.0 (compatible)`, is also out of date.

![Beacon](screenshots/03-beacon.jpg)

### 5. Data theft over DNS (T1048.003, critical)

Filter: `dns.qry.name contains "cdn-updates"`

There were 36 queries under `sync.cdn-updates.example`. Each name held a sequence
number and up to 48 characters of Base32 text. Full-size names were 78 characters
long, while the longest normal name in the capture was 38. Joining the pieces in
order and decoding them produced a 1,072-byte customer list.

## Ruled out

`/healthz` was requested every 4 seconds by `LabMonitor/2.1` and triggered the beacon
rule. The same traffic appears in the baseline capture, recorded without any attack,
so it was classed as legitimate monitoring.

## What the capture cannot show

- **Who did it.** All traffic shares one IP address, so the stages are linked by
  timing and order, not by proof of a single attacker.
- **What ran on the host.** Confirming the source of the beacon would need endpoint
  logs.

## Recommended response

1. Disable the `jsmith` account, end its sessions and reset the password.
2. Isolate the host that sent the beacon, and preserve its memory and disk.
3. Block `sync.cdn-updates.example`, and search DNS logs for other hosts using it.
4. Turn off HTTP login, and require TLS and multi-factor authentication.
5. Add login rate limits, and alert on a success that follows repeated failures.
6. Send all DNS through a monitored resolver, and alert on long, random-looking names.
