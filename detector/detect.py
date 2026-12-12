#!/usr/bin/env python3
"""Find common attack behaviour in a packet capture.

tshark does the protocol decoding; this script applies five rules on top.

    detect.py captures/attack.pcap
    detect.py captures/attack.pcap --allow-agent LabMonitor --extract-dns out/
"""
import argparse
import base64
import binascii
import json
import math
import re
import shutil
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

# Thresholds. Chosen by comparing the baseline and attack captures.
SCAN_PORTS, SCAN_WINDOW = 15, 10.0      # distinct ports per source, in seconds
BRUTE_FAILURES, BRUTE_WINDOW = 5, 60.0  # HTTP 401s per client and URL
BEACON_MIN, BEACON_MAX_CV = 10, 0.20    # requests, and stdev/mean of the gaps
TUNNEL_NAMES = 10                       # distinct subdomains under one parent
TUNNEL_LABEL, TUNNEL_ENTROPY = 30, 3.5  # label length, and bits per character

LAB_DECODE = ["tcp.port==18080,http", "tcp.port==18443,tls", "udp.port==15300,dns"]


def tshark(pcap, display_filter, fields, decode):
    exe = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"
    command = [exe, "-n", "-r", str(pcap), "-Y", display_filter, "-T", "fields",
               "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|"]
    for rule in decode:
        command += ["-d", rule]
    for field in fields:
        command += ["-e", field]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        sys.exit(f"tshark failed: {result.stderr.strip()}")
    return [dict(zip(fields, line.split("\t"))) for line in result.stdout.splitlines()]


def entropy(text):
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def finding(rule, technique, severity, summary, frames, display_filter, **evidence):
    return {"rule": rule, "attack_technique": technique, "severity": severity,
            "summary": summary, "first_frame": min(frames), "last_frame": max(frames),
            "wireshark_filter": display_filter, "evidence": evidence}


def port_scan(pcap, decode):
    rows = tshark(pcap, "tcp.flags.syn==1 && tcp.flags.ack==0",
                  ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport"], decode)
    pairs = defaultdict(list)
    for r in rows:
        pairs[r["ip.src"], r["ip.dst"]].append(
            (float(r["frame.time_epoch"]), int(r["frame.number"]), int(r["tcp.dstport"])))
    for (src, dst), syns in pairs.items():
        hits, start = [], 0
        for end in range(len(syns)):
            while syns[end][0] - syns[start][0] > SCAN_WINDOW:
                start += 1
            if len({s[2] for s in syns[start:end + 1]}) >= SCAN_PORTS:
                hits += syns[start:end + 1]
        if hits:
            ports = {s[2] for s in hits}
            yield finding("port_scan", "T1046 Network Service Discovery", "medium",
                          f"{src} probed {len(ports)} ports on {dst}", [s[1] for s in hits],
                          "tcp.flags.syn==1 && tcp.flags.ack==0",
                          distinct_ports=len(ports), lowest=min(ports), highest=max(ports))


def http_exchanges(pcap, decode):
    """Pair each HTTP request with the response on the same TCP stream."""
    rows = tshark(pcap, "http.request || http.response",
                  ["frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "ip.dst",
                   "tcp.dstport", "http.request.method", "http.request.uri", "http.user_agent",
                   "http.response.code", "http.authbasic", "urlencoded-form.key",
                   "urlencoded-form.value"], decode)
    waiting, exchanges = defaultdict(list), []
    for r in rows:
        if r["http.request.method"]:
            r["status"] = ""
            waiting[r["tcp.stream"]].append(r)
            exchanges.append(r)
        elif waiting[r["tcp.stream"]]:
            waiting[r["tcp.stream"]].pop(0)["status"] = r["http.response.code"]
    return exchanges


def brute_force(exchanges):
    groups = defaultdict(list)
    for r in exchanges:
        path = r["http.request.uri"].split("?")[0]
        groups[r["ip.src"], r["ip.dst"], r["tcp.dstport"], path, r["http.user_agent"]].append(r)
    for (src, dst, port, path, agent), rows in groups.items():
        failed = [r for r in rows if r["status"] == "401"]
        times = [float(r["frame.time_epoch"]) for r in failed]
        if not any(times[i + BRUTE_FAILURES - 1] - times[i] <= BRUTE_WINDOW
                   for i in range(len(times) - BRUTE_FAILURES + 1)):
            continue
        later = [r for r in rows if r["status"].startswith("2")
                 and float(r["frame.time_epoch"]) > times[BRUTE_FAILURES - 1]]
        outcome = "then a successful login" if later else "no success seen"
        yield finding("brute_force", "T1110 Brute Force", "critical" if later else "high",
                      f"{len(failed)} failed logins to {dst}:{port}{path}, {outcome}",
                      [int(r["frame.number"]) for r in failed + later[:1]],
                      f'http.request.uri == "{path}" || http.response.code == 401',
                      source=src, failures=len(failed), succeeded=bool(later),
                      success_frame=int(later[0]["frame.number"]) if later else None,
                      user_agent=agent)


def cleartext_credentials(exchanges):
    hits, users = [], set()
    for r in exchanges:
        form = dict(zip(r["urlencoded-form.key"].split("|"), r["urlencoded-form.value"].split("|")))
        if any(re.search("pass|pwd", key, re.I) for key in form):
            hits.append(r)
            users.update(v for k, v in form.items() if re.search("user|login|email", k, re.I))
        elif r["http.authbasic"]:
            hits.append(r)
            users.add(r["http.authbasic"].split(":")[0])
    if hits:
        # Passwords are counted, never printed.
        yield finding("cleartext_credentials", "T1040 Network Sniffing (exposure)", "high",
                      f"{len(hits)} requests sent a password over unencrypted HTTP",
                      [int(r["frame.number"]) for r in hits],
                      'urlencoded-form.key contains "pass" || http.authbasic',
                      accounts=sorted(users), requests=len(hits))


def beaconing(exchanges, allow_agents):
    groups = defaultdict(list)
    for r in exchanges:
        path = r["http.request.uri"].split("?")[0]
        groups[r["ip.src"], r["ip.dst"], r["tcp.dstport"], path, r["http.user_agent"]].append(r)
    for (src, dst, port, path, agent), rows in groups.items():
        if len(rows) < BEACON_MIN or any(a in agent for a in allow_agents):
            continue
        times = [float(r["frame.time_epoch"]) for r in rows]
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.mean(gaps)
        variation = statistics.pstdev(gaps) / mean if mean else 1
        # Sub-second repetition is a burst (page load, brute force), not a beacon.
        if mean >= 1 and variation <= BEACON_MAX_CV:
            yield finding("beaconing", "T1071.001 Web Protocols (C2)", "high",
                          f"{len(rows)} requests to {dst}:{port}{path} every {mean:.1f}s",
                          [int(r["frame.number"]) for r in rows],
                          f'http.request.uri contains "{path}"', source=src,
                          requests=len(rows), mean_interval_s=round(mean, 2),
                          variation=round(variation, 3), user_agent=agent)


def dns_tunnel(pcap, decode, extract_to=None):
    rows = tshark(pcap, "dns.flags.response==0", ["frame.number", "ip.src", "dns.qry.name"], decode)
    parents = defaultdict(list)
    for r in rows:
        labels = r["dns.qry.name"].lower().split(".")
        longest = max(range(len(labels)), key=lambda i: len(labels[i]))
        if len(labels[longest]) >= TUNNEL_LABEL and entropy(labels[longest]) >= TUNNEL_ENTROPY:
            parents[r["ip.src"], ".".join(labels[longest + 1:])].append((r, labels, longest))
    for (src, parent), hits in parents.items():
        if len({h[0]["dns.qry.name"] for h in hits}) < TUNNEL_NAMES:
            continue
        data = [labels[i] for _, labels, i in hits]
        evidence = dict(source=src, queries=len(hits), longest_label=max(map(len, data)),
                        mean_entropy=round(statistics.mean(map(entropy, data)), 2))
        recovered = decode_base32(hits)
        if recovered:
            evidence["recovered_bytes"] = len(recovered)
            if extract_to:
                extract_to.mkdir(parents=True, exist_ok=True)
                target = extract_to / "dns_recovered.bin"
                target.write_bytes(recovered)
                evidence["recovered_file"] = str(target)
        yield finding("dns_tunnel", "T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol",
                      "critical", f"{len(hits)} encoded DNS queries under {parent}",
                      [int(h[0]["frame.number"]) for h in hits],
                      f'dns.qry.name contains "{parent}"', **evidence)


def decode_base32(hits):
    """Rebuild data sent as <sequence>.<base32 chunk>.<domain>, if it is that."""
    chunks = {}
    for _, labels, i in hits:
        if i == 0 or not labels[i - 1].isdigit():
            return None
        chunks[int(labels[i - 1])] = labels[i]
    if sorted(chunks) != list(range(len(chunks))):
        return None  # a query is missing, so the result would be corrupt
    text = "".join(chunks[n] for n in sorted(chunks)).upper()
    try:
        return base64.b32decode(text + "=" * (-len(text) % 8))
    except binascii.Error:
        return None


def analyze(pcap, allow_agents=(), decode=LAB_DECODE, extract_to=None):
    exchanges = http_exchanges(pcap, decode)
    results = [*port_scan(pcap, decode), *brute_force(exchanges),
               *cleartext_credentials(exchanges), *beaconing(exchanges, allow_agents),
               *dns_tunnel(pcap, decode, extract_to)]
    return sorted(results, key=lambda f: f["first_frame"])


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--allow-agent", action="append", default=[], metavar="TEXT",
                        help="ignore beacons whose User-Agent contains TEXT (repeatable)")
    parser.add_argument("--extract-dns", type=Path, metavar="DIR",
                        help="write data recovered from DNS queries to DIR")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    args = parser.parse_args()
    if not args.pcap.is_file():
        parser.error(f"no such capture: {args.pcap}")

    results = analyze(args.pcap, args.allow_agent, extract_to=args.extract_dns)
    if args.json:
        print(json.dumps(results, indent=2))
        return
    print(f"{args.pcap}: {len(results)} finding(s)")
    for f in results:
        print(f"\n[{f['severity'].upper()}] {f['rule']}  ({f['attack_technique']})")
        print(f"  {f['summary']}")
        print(f"  frames {f['first_frame']}-{f['last_frame']}   filter: {f['wireshark_filter']}")
        print("  " + ", ".join(f"{k}={v}" for k, v in f["evidence"].items()))


if __name__ == "__main__":
    main()
