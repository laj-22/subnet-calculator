# Subnet Calculator & Practice

[![tests](https://github.com/laj-22/subnet-calculator/actions/workflows/tests.yml/badge.svg)](https://github.com/laj-22/subnet-calculator/actions/workflows/tests.yml)

**Live: https://laj-22.github.io/subnet-calculator/**

Every subnetting task in one page, and endless practice questions with worked answers. It runs entirely in your browser, works offline, and sends nothing anywhere.

![Subnet Calculator](preview.png)

## What it does

| Section | Tools |
|---|---|
| **Look up** | **Calculator**: network, broadcast, host range, usable hosts, clients, wildcard, class and borrowed bits, binary view, and the by-hand "magic number" steps. Type only a mask (`/27`, `255.255.255.224`) to see everything that mask gives you. **Check**: is an IP inside a network, are two IPs in the same subnet. **Convert**: decimal ↔ hex ↔ binary, IPv4 ↔ binary/integer, IPv6 per-hextet tables, EUI-64 from a MAC. |
| **Size & split** | **Hosts → size** (with growth % and gateway), **Split** by number of subnets, hosts per subnet, both at once, or a new prefix (IPv4 and IPv6), **VLSM** allocation with free space. |
| **Design** | **VLAN plan**: nested segmentation (company → site → building → VLANs). Every group gets one aligned block that summarises to a single route, and it generates Cisco VLAN / SVI / DHCP config. **Summarize** routes, **Range → CIDR**. |
| **Learn & practise** | **Practice**: endless random questions in 5 topics (IPv4 basics, masks, subnetting and design, binary and hex, IPv6) at 3 levels. Every answer comes with worked steps. If your answer matches a common mistake (broadcast instead of network, forgetting the −2, counting subnets from 0, using the mask octet as the block size, `::` twice…), it tells you which mistake and why. Also a **Quick guide** and a **Cheat table** of every prefix. |

Edge cases handled: /31 links (RFC 3021), /32 host routes, the old 2ⁿ − 2 subnet rule, RFC 1918 / CGNAT / APIPA / documentation ranges, IPv6 shortest form (RFC 5952).

## Terminal version

`subnet.py` does the same from the command line (Python 3, standard library only):

```bash
python3 subnet.py 192.168.1.130/26          # everything about that subnet
python3 subnet.py /27                       # everything a mask gives you
python3 subnet.py explain 172.16.45.200/20  # the by-hand steps
python3 subnet.py hosts 500 --growth 20
python3 subnet.py split 192.168.1.0/24 --count 5 --hosts 25
python3 subnet.py vlsm 192.168.10.0/24 Sales=100 HR=50 WAN=2
python3 subnet.py plan --example > plan.txt && python3 subnet.py plan plan.txt --config
python3 subnet.py convert 2001:db8::1 0x2001 192.168.1.1
python3 subnet.py eui64 FC:99:47:75:CE:E0 2001:db8:acad:1::/64
python3 subnet.py ifaces        # your interfaces and their subnets (VPN tunnels too)
python3 subnet.py routes        # networks reachable, from every routing table
python3 subnet.py --help
```

## Tests

```bash
pip install pytest
pytest -q
```

122 tests:
- textbook answers
- CLI error handling
- every calculator formula, checked against Python's `ipaddress` module on thousands of random inputs
- every practice answer, recomputed independently in Python, with every common-mistake explanation checked
- the real page in headless Chrome at desktop and phone width

## License

MIT
