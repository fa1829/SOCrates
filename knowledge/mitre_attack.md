# T1046 - Network Service Discovery
Adversaries scan for open ports and services (e.g., nmap, masscan) to map the
attack surface before exploitation. Indicators: many connection attempts from
one source to sequential ports or hosts in a short window. Typical response:
rate-limit or block the source at the perimeter, check whether any scanned
service answered, and watch the source for follow-on exploitation attempts.

# T1190 - Exploit Public-Facing Application
Exploitation of internet-exposed services (SQL injection, RCE, path traversal).
Indicators: attack-pattern signatures against web ports (80/443/8080), often
following reconnaissance from the same source. Typical response: inspect WAF
and application logs for success indicators, virtual-patch or block, verify
whether the payload reached the backend.

# T1110 - Brute Force
Repeated authentication attempts (SSH, RDP, web logins) to guess credentials.
Indicators: high-volume auth failures from one source, dictionary patterns.
Typical response: enforce lockout and MFA, block source, review for any
successful login from the same IP (that changes severity to critical).

# T1071.004 - Application Layer Protocol: DNS (C2 / Tunneling)
Command-and-control or exfiltration hidden in DNS queries. Indicators: high
entropy or very long subdomains, abnormal query volume from an internal host,
TXT-record abuse. Typical response: sinkhole the domain, isolate the internal
host, capture traffic for forensics. An internal source IP makes this
high-to-critical: it implies an existing compromise.

# T1498 - Network Denial of Service
Volumetric or protocol floods (SYN flood, UDP amplification) aimed at
exhausting bandwidth or state. Indicators: massive packet/flow counts, many
sources or spoofed sources, one destination. Typical response: engage upstream
mitigation, rate-limit, and preserve netflow evidence. Note: in 5G/telecom
environments, mitigation policy can be adaptive (see research on RL-based
DDoS mitigation).

# T1595 - Active Scanning (Reconnaissance)
Pre-attack probing of infrastructure. Often benign scanners (Shodan, research)
but can precede targeted attacks. Correlation with later exploit attempts from
the same source raises confidence of malicious intent.
