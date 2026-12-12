# Packet Threat Hunting Lab

A small, repeatable lab that simulates a four-stage intrusion, captures it with
Wireshark's `dumpcap`, and finds it again using only the packets.

It contains the traffic generator, two packet captures, a Python detection script,
tests, and an [incident report](REPORT.md) written from the evidence.

**Everything here is simulated.** All traffic stays on `127.0.0.1`, and the
accounts, passwords, domains and "stolen" records are invented.

## What the lab shows

| Stage | What it looks like on the wire | MITRE ATT&CK | Detection rule |
|---|---|---|---|
| Port scan | 120 ports probed in 3 seconds, almost all answered with RST | T1046 | 15+ distinct ports from one source in 10 s |
| Password guessing | 13 HTTP 401 responses, then a 200 | T1110 | 5+ failures on one URL in 60 s |
| Command-and-control beacon | The same request every 3 s or so | T1071.001 | 10+ requests with very regular gaps |
| Data theft over DNS | 36 queries with long, random-looking names | T1048.003 | 10+ long, high-entropy names under one domain |

A fifth rule reports passwords sent over unencrypted HTTP (T1040).

The detector also rebuilds the stolen file from the DNS query names. The tests
confirm the result matches the original exactly.

![DNS queries carrying encoded data](screenshots/04-dns-tunnel.jpg)

## Try it

You need Python 3 (tested on 3.12) and Wireshark (tested on 4.6), which includes `tshark`. There are no
Python packages to install.

```bash
# Analyze the included capture
python3 detector/detect.py captures/attack.pcap --allow-agent LabMonitor --extract-dns out

# Run the tests
python3 -m unittest discover -s tests

# Record your own captures into a separate folder (about 3 minutes)
./run_lab.sh my-captures
```

Recording needs permission to capture packets: install ChmodBPF with Wireshark on
macOS, or join the `wireshark` group on Linux. The lab has been run on macOS only.

To open a capture in Wireshark, tell it which protocols use the lab's ports:

```bash
wireshark -r captures/attack.pcap -d tcp.port==18080,http -d tcp.port==18443,tls -d udp.port==15300,dns
```

## Results

| Capture | Packets | Findings | Notes |
|---|---|---|---|
| `baseline.pcap` | 720 | 1 | A false positive: the health check |
| `attack.pcap` | 1,621 | 6 | All 4 stages, the cleartext passwords, and the same false positive |

**The false positive is deliberate.** A monitoring tool polls `/healthz` every 4
seconds, which looks just like a beacon. Timing alone cannot tell them apart, so an
analyst has to identify the source and then allow it with `--allow-agent`. An
attacker could copy that User-Agent, so a real deployment should also match on the
source host and destination.

## Limits

- Thresholds were set using these two captures. They are not tuned for a real
  network, and the results are not a measure of real-world accuracy.
- Every host is `127.0.0.1`, so the capture has no ARP, DHCP, routing or real
  latency, and rules that group by source IP see one host.
- A slow scan, a beacon with more random timing, or short DNS labels would get past
  these rules.
- The detector cannot see inside TLS.

## Files

| Path | Purpose |
|---|---|
| `lab/traffic_lab.py` | Generates the normal and attack traffic |
| `run_lab.sh` | Records both captures |
| `detector/detect.py` | The five detection rules |
| `captures/*.truth.json` | What was really generated. Used by the tests, never by the detector |
| `tests/test_detect.py` | Compares findings with the truth file |
| `REPORT.md` | Incident report with frame numbers and filters |
