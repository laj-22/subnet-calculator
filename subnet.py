#!/usr/bin/env python3
"""subnet - subnetting calculator for exams, pentests and real network design.

  subnet 192.168.1.130/26            everything about that subnet
  subnet 192.168.1.130 255.255.255.192
  subnet /27   or   subnet 255.255.255.224   everything a mask gives you
  subnet explain 172.16.45.200/20    the by-hand (magic number) steps
  subnet hosts 500 --growth 20       smallest subnet for 500 devices + 20% growth
  subnet split 10.0.0.0/24 --count 6 | --prefix 27 | --hosts 30
  subnet vlsm 10.0.0.0/24 Sales=100 HR=50 WAN=2
  subnet plan myplan.txt [--config]  VLANs / segments inside segments (subnet plan --example)
  subnet summarize 192.168.0.0/24 192.168.1.0/24
  subnet range 10.0.0.5 10.0.0.40    IP range -> CIDR blocks
  subnet check 10.0.0.70 10.0.0.64/26   is the IP inside the network?
  subnet check 10.0.0.5 10.0.0.70 /26   are both IPs in the same subnet?
  subnet split 192.168.1.0/24 --count 5 --hosts 25   both conditions
  subnet split 2001:db8:acad::/48 --prefix 64 --nth 10
  subnet convert 2001:db8::1 | 192.168.1.1 | 0x2001 | 0b1010 | 8193
  subnet eui64 00:1a:2b:3c:4d:5e 2001:db8:acad:1::/64
  subnet ifaces [tun0]               your interfaces and subnets (VPN too)
  subnet routes                      networks reachable (what the VPN pushed)
  subnet table                       /8 ... /32 cheat table
  subnet 10.0.0.0/28 --list          one usable IP per line (targets file)

Web version and guide: https://laj-22.github.io/subnet-calculator/
"""
import argparse
import ipaddress as ipa
import math
import re
import sys
from itertools import islice

SPECIAL_V4 = [
    ("0.0.0.0/8", "\"This\" network (not routable)"),
    ("10.0.0.0/8", "Private (RFC 1918), the big enterprise block"),
    ("100.64.0.0/10", "Carrier-grade NAT (RFC 6598), ISP side"),
    ("127.0.0.0/8", "Loopback (this machine)"),
    ("169.254.0.0/16", "Link-local / APIPA: the host got no DHCP lease"),
    ("172.16.0.0/12", "Private (RFC 1918), 172.16.0.0 - 172.31.255.255"),
    ("192.0.2.0/24", "Documentation (TEST-NET-1)"),
    ("192.168.0.0/16", "Private (RFC 1918), home / small office block"),
    ("198.18.0.0/15", "Benchmarking (RFC 2544)"),
    ("198.51.100.0/24", "Documentation (TEST-NET-2)"),
    ("203.0.113.0/24", "Documentation (TEST-NET-3)"),
    ("224.0.0.0/4", "Multicast (class D)"),
    ("240.0.0.0/4", "Reserved (class E)"),
    ("255.255.255.255/32", "Limited broadcast"),
]
SPECIAL_V6 = [
    ("::/128", "Unspecified"),
    ("::1/128", "Loopback"),
    ("::ffff:0:0/96", "IPv4-mapped"),
    ("64:ff9b::/96", "NAT64"),
    ("2000::/3", "Global unicast (public)"),
    ("2001:db8::/32", "Documentation"),
    ("fc00::/7", "Unique local (private, like RFC 1918)"),
    ("fe80::/10", "Link-local"),
    ("ff00::/8", "Multicast"),
]
SPECIAL = {4: [(ipa.ip_network(n), d) for n, d in SPECIAL_V4],
           6: [(ipa.ip_network(n), d) for n, d in SPECIAL_V6]}


class Error(Exception):
    pass


def classify(net):
    """Most specific special range that contains net, else Public / Mixed."""
    inside = [(s, d) for s, d in SPECIAL[net.version] if net.subnet_of(s)]
    if inside:
        return max(inside, key=lambda x: x[0].prefixlen)[1]
    if any(net.overlaps(s) for s, _ in SPECIAL[net.version]):
        return "Mixed: spans public and special ranges"
    return "Public" if net.version == 4 else "Not in a common IPv6 block"


def usable(net):
    """Usable host count; /31 and /32 (IPv6 /127, /128) follow RFC 3021 / 6164."""
    host_bits = net.max_prefixlen - net.prefixlen
    if net.version == 6 or host_bits <= 1:
        return net.num_addresses
    return net.num_addresses - 2


def host_range(net):
    if net.num_addresses <= 2 or net.version == 6:
        return net[0], net[-1]
    return net[1], net[-2]


def ipv4_class(ip):
    o = int(ip) >> 24
    if o < 128:
        return "A", 8
    if o < 192:
        return "B", 16
    if o < 224:
        return "C", 24
    if o < 240:
        return "D (multicast)", None
    return "E (reserved)", None


def typical_use(net):
    p = net.prefixlen
    if net.version == 6:
        return {128: "Single host / loopback", 127: "Point-to-point link (RFC 6164)",
                64: "Standard LAN/VLAN, always /64 (SLAAC needs it)",
                56: "Home or small site from an ISP (256 x /64)",
                48: "Enterprise site (65,536 x /64)",
                32: "ISP / large organisation allocation"}.get(
            p, "Between the standard sizes /128 /127 /64 /56 /48 /32")
    uses = [
        (32, "Single host: loopback, host route, firewall rule for one IP"),
        (31, "Point-to-point router link (RFC 3021, both IPs usable)"),
        (30, "Point-to-point WAN link, classic style (2 hosts)"),
        (29, "Tiny segment: ISP static block, small DMZ, a few servers"),
        (28, "Small segment: server group, printers, out-of-band management"),
        (27, "Small team VLAN or small office (up to 30 devices)"),
        (26, "Department VLAN (up to 62 devices)"),
        (25, "Large department or floor (up to 126 devices)"),
        (24, "Standard LAN/VLAN, the everyday default (254 devices)"),
        (23, "Big VLAN or floor Wi-Fi (510 devices)"),
        (22, "Large Wi-Fi / building (1,022 devices), about the largest sane flat VLAN"),
        (20, "Building or small site block, carved into /24 VLANs"),
        (16, "Site, campus or cloud VPC (AWS default VPC is a /16), carved into /24s"),
        (12, "Region or large organisation (172.16.0.0/12 = all of the medium private range)"),
        (8, "Whole-enterprise plan (10.0.0.0/8): /16 per region or site, /24 per VLAN"),
        (0, "ISP / registry allocation scale, never one network"),
    ]
    return next(text for limit, text in uses if p >= limit)


def hosts_to_prefix(n, version=4):
    """Smallest classic subnet (network + broadcast reserved) holding n hosts."""
    if n < 1:
        raise Error("hosts must be 1 or more")
    bits = 32 if version == 4 else 128
    for h in range(2, bits + 1):
        if 2 ** h - 2 >= n:
            return bits - h
    raise Error(f"{n:,} hosts do not fit in IPv{version}")


def parse_iface(text, mask=None):
    """'1.2.3.4/26', '1.2.3.4/255.255.255.192', wildcard '/0.0.0.63', or a separate mask."""
    if mask:
        text = f"{text}/{mask.lstrip('/')}"
    try:
        return ipa.ip_interface(text.strip())
    except ValueError as e:
        raise Error(f"bad address or mask: {text!r} ({e})") from None


def parse_net(text, strict=False):
    try:
        return ipa.ip_network(text.strip(), strict=strict)
    except ValueError as e:
        raise Error(f"bad network: {text!r} ({e})") from None


def parse_ip(text):
    try:
        return ipa.ip_address(text.strip())
    except ValueError as e:
        raise Error(f"bad IP: {text!r} ({e})") from None


def binary(ip, prefix):
    bits = format(int(ip), "032b")
    out = ""
    for i, b in enumerate(bits):
        if i == prefix:
            out += "|"
        elif i and i % 8 == 0:
            out += "."
        out += b
    return out + ("|" if prefix == 32 else "")


def rows(pairs):
    width = max(len(k) for k, _ in pairs)
    return "\n".join(f"  {k:<{width}}  {v}" for k, v in pairs)


def table(headers, data):
    cols = list(zip(headers, *data))
    widths = [max(len(str(c)) for c in col) for col in cols]
    line = lambda r: "  ".join(str(c).ljust(w) for c, w in zip(r, widths)).rstrip()
    return "\n".join([line(headers), line(["-" * w for w in widths])] + [line(r) for r in data])


def info(iface):
    ip, net = iface.ip, iface.network
    first, last = host_range(net)
    n = usable(net)
    out = [("Network", str(net))]
    if net.version == 4:
        p = net.prefixlen
        out += [
            ("Netmask", f"{net.netmask}   (/{p})"),
            ("Wildcard", f"{net.hostmask}   (Cisco ACLs, OSPF)"),
            ("Network addr", str(net.network_address)),
            ("First usable", f"{first}   (usually the gateway)" if p < 31 else str(first)),
            ("Last usable", str(last)),
            ("Broadcast", str(net.broadcast_address) if p < 31 else "none (/31 and /32 have no broadcast)"),
            ("Addresses", f"{net.num_addresses:,} total = 2^{32 - p}"),
            ("Usable hosts", f"{n:,}" + ("" if p < 31 else "   (RFC 3021)")),
        ]
        if p <= 30:
            out.append(("Clients", f"{n - 1:,}   (usable minus 1 gateway)"))
        cls, default = ipv4_class(ip)
        if default is None:
            out.append(("Class", cls))
        elif p == default:
            out.append(("Class", f"{cls} (default /{default}): classful network, not subnetted"))
        elif p > default:
            borrowed = p - default
            index = ((int(net.network_address) >> (32 - p)) & (2 ** borrowed - 1)) + 1
            out.append(("Class", f"{cls} (default /{default}): {borrowed} bits borrowed -> "
                                 f"{2 ** borrowed:,} subnets of /{p}, this is #{index:,}"
                                 + (f" (old 2^n-2 rule: {2 ** borrowed - 2:,})" if borrowed >= 2 else "")))
        else:
            out.append(("Class", f"{cls} (default /{default}): /{p} is a supernet "
                                 f"of {2 ** (default - p):,} class {cls} networks"))
        out += [("Type", classify(net)), ("Typical use", typical_use(net))]
        if p > 0:
            out.append(("Previous", prev_next(net, -1)))
            out.append(("Next", prev_next(net, 1)))
        out += [("Binary IP", binary(ip, p)), ("Binary mask", binary(net.netmask, p)),
                ("Hex", f"{int(ip):08X}")]
        if net.num_addresses > 2 and ip == net.network_address:
            out.append(("Note", f"{ip} is the network address, not a usable host"))
        elif net.num_addresses > 2 and ip == net.broadcast_address:
            out.append(("Note", f"{ip} is the broadcast address, not a usable host"))
    else:
        p = net.prefixlen
        out += [("Expanded", net.network_address.exploded),
                ("First", str(first)), ("Last", str(last)),
                ("Addresses", f"2^{128 - p}" + (f" = {net.num_addresses:,}" if p >= 96 else ""))]
        if p <= 64:
            out.append(("/64 LANs", f"{2 ** (64 - p):,}"))
        out += [("Type", classify(net)), ("Typical use", typical_use(net))]
    return f"{iface}  (IPv{net.version})\n" + rows(out)


def prev_next(net, step):
    start = int(net.network_address) + step * net.num_addresses
    if not 0 <= start < 2 ** net.max_prefixlen:
        return "none (edge of the address space)"
    return str(ipa.ip_network((start, net.prefixlen)))


def explain(iface):
    if iface.version != 4:
        raise Error("explain is for IPv4 (IPv6 LANs are always /64)")
    ip, net, p = iface.ip, iface.network, iface.network.prefixlen
    ipo = [int(x) for x in str(ip).split(".")]
    mo = [int(x) for x in str(net.netmask).split(".")]
    steps = [f"Find network, broadcast and hosts for {iface} by hand:", ""]
    steps.append(f"1. /{p} means {p} ones in the mask -> {net.netmask}")
    if p % 8 == 0 or p == 32:
        keep = p // 8
        steps.append(f"2. /{p} lands on an octet boundary: keep the first {keep} octet(s) of the IP, "
                     f"zero the rest for the network, 255 them for the broadcast.")
    else:
        i = p // 8
        block = 256 - mo[i]
        net_o = ipo[i] // block * block
        bits = p - 8 * i
        starts = list(range(0, 256, block))
        shown = ", ".join(map(str, starts)) if len(starts) <= 16 else \
            ", ".join(map(str, starts[:6])) + ", ... " + ", ".join(map(str, starts[-2:]))
        steps += [
            f"2. Interesting octet = octet {i + 1} (mask {mo[i]} there; {bits} bits of the prefix "
            f"fall in it: {' + '.join(str(2 ** (7 - b)) for b in range(bits))} = {mo[i]})",
            f"3. Block size (magic number) = 256 - {mo[i]} = {block}",
            f"   Subnets start at: {shown}",
            f"4. The IP has {ipo[i]} in octet {i + 1}; {ipo[i]} // {block} = {ipo[i] // block}, "
            f"x {block} = {net_o} -> this subnet runs {net_o} to {net_o + block - 1} in that octet",
            "   Octets after it: 0 for the network, 255 for the broadcast.",
        ]
    h = 32 - p
    steps += [
        f"{'5' if p % 8 else '3'}. Host bits = 32 - {p} = {h} -> 2^{h} = {2 ** h:,} addresses"
        + (f", minus network and broadcast = {2 ** h - 2:,} usable" if h >= 2 else
           " (RFC 3021: all usable, no broadcast)"),
        "",
        f"Network   {net.network_address}",
        f"Broadcast {net.broadcast_address}",
        f"Hosts     {host_range(net)[0]} - {host_range(net)[1]}  ({usable(net):,} usable)",
    ]
    return "\n".join(steps)


def parse_mask(text):
    """'/27', '27', '255.255.255.224' or wildcard '0.0.0.31' -> prefix length."""
    t = text.strip().lstrip("/")
    if t.isdigit() and int(t) <= 32:
        return int(t)
    try:
        return ipa.ip_network(f"0.0.0.0/{t}").prefixlen
    except ValueError:
        raise Error(f"bad mask: {text!r}") from None


def looks_like_mask(text):
    t = text.strip()
    if re.fullmatch(r"/\d{1,2}", t):
        return int(t[1:]) <= 32
    return t.startswith("255.") and t.count(".") == 3 and _valid_mask(t)


def _valid_mask(t):
    try:
        ipa.ip_network(f"0.0.0.0/{t}")
        return True
    except ValueError:
        return False


def cmd_mask(text):
    p = parse_mask(text)
    net = ipa.ip_network((0, p))
    h = 32 - p
    out = [f"Mask /{p} = {net.netmask}  (wildcard {net.hostmask})", "",
           rows([("Binary mask", binary(net.netmask, p)),
                 ("Network bits", f"{p}"), ("Host bits", f"{h}"),
                 ("Addresses", f"2^{h} = {2 ** h:,} per subnet"),
                 ("Usable hosts", f"2^{h} - 2 = {max(2 ** h - 2, 0):,}   (-1 network address, -1 broadcast)"
                  if h >= 2 else f"{2 ** h} (/31 links per RFC 3021 and /32 host routes do not subtract 2)"),
                 ("Clients", f"{2 ** h - 3:,}   (usable minus 1 gateway)" if h >= 2 else "-")])]
    if p % 8:
        i = p // 8
        m = int(str(net.netmask).split(".")[i])
        block = 256 - m
        starts = list(range(0, 256, block))
        shown = ", ".join(map(str, starts)) if len(starts) <= 32 else \
            ", ".join(map(str, starts[:8])) + ", ... " + ", ".join(map(str, starts[-2:]))
        out += ["", f"Interesting octet: {i + 1} (mask {m})   Block size: 256 - {m} = {block}",
                f"Subnets start at (octet {i + 1}): {shown}",
                f"Each runs start to start+{block - 1} in that octet; broadcast = next start - 1"
                + (", later octets 255" if i < 3 else "")]
    else:
        if 0 < p < 32:
            out += ["", f"On an octet boundary: networks step by 1 in octet {p // 8}; octets after it are all host part"]
    data = []
    for cls, default in (("A", 8), ("B", 16), ("C", 24)):
        if p < default:
            data.append((cls, f"/{default}", "-", f"supernet of {2 ** (default - p):,} class {cls} networks", "-"))
            continue
        b = p - default
        data.append((cls, f"/{default}", b, f"{2 ** b:,}", f"{max(2 ** b - 2, 0):,}" if b >= 2 else "n/a"))
    out += ["", "If this mask is used inside a classful network:",
            table(["Class", "Default", "Borrowed bits", "Subnets 2^b", "Old rule 2^b - 2"], data),
            "", "Old rule: exams written before 'ip subnet-zero' (Cisco default since IOS 12.0) drop the",
            "first and last subnet. Modern answer = 2^b. Hosts always lose 2 (network + broadcast).",
            "", f"Typical use: {typical_use(net)}"]
    return "\n".join(x for x in out if x is not None)


def cmd_hosts(n, growth=0, gateways=1):
    if n < 1:
        raise Error("devices must be 1 or more")
    need = math.ceil(n * (1 + growth / 100)) + gateways
    p = hosts_to_prefix(need)
    size = 2 ** (32 - p)
    lines = [
        f"Devices {n:,}" + (f" + {growth}% growth" if growth else "")
        + (f" + {gateways} gateway(s)" if gateways else "") + f" = {need:,} addresses needed",
        "",
        rows([
            ("Use", f"/{p}   mask {ipa.ip_network((0, p)).netmask}"),
            ("Usable", f"{size - 2:,}   (spare {size - 2 - need:,}, {need / (size - 2):.0%} full)"),
            ("Bigger", f"/{p - 1}   {2 * size - 2:,} usable" if p > 0 else "-"),
            ("Typical use", typical_use(ipa.ip_network((0, p)))),
        ]),
    ]
    if need <= 2:
        lines.append("\nPoint-to-point router link? /31 gives exactly 2 usable (RFC 3021).")
    if p < 22:
        lines.append(f"\nWarning: /{p} is one huge broadcast domain. Usually split it into "
                     f"several /24 or /23 VLANs instead (use: subnet split).")
    return "\n".join(lines)


def subnet_rows(nets):
    return [(i + 1, str(n), str(host_range(n)[0]), str(host_range(n)[1]),
             str(n.broadcast_address) if n.num_addresses > 2 and n.version == 4 else "-",
             f"{usable(n):,}") for i, n in enumerate(nets)]


def limited(nets, total):
    nets = list(nets)
    data = table(["#", "Subnet", "First usable", "Last usable", "Broadcast", "Usable"], subnet_rows(nets))
    if total > len(nets):
        data += f"\n... {total - len(nets):,} more (use --limit 0 to show all)"
    return data


def cmd_split(parent, count=None, prefix=None, hosts=None, limit=64, nth=None):
    p = parent.prefixlen
    if count is not None and count < 1:
        raise Error("--count must be 1 or more")
    if hosts is not None and hosts < 1:
        raise Error("--hosts must be 1 or more")
    if prefix is not None:
        if count is not None or hosts is not None:
            raise Error("use --prefix on its own, or --count and/or --hosts")
        new, why = prefix, f"/{prefix} requested"
    elif count is not None and hosts is not None:
        lo, hi = p + (count - 1).bit_length(), hosts_to_prefix(hosts, parent.version)
        if lo > hi:
            raise Error(f"impossible: {count:,} subnets need /{lo} or longer, but {hosts:,} hosts "
                        f"need /{hi} or shorter. Use a bigger network than {parent}.")
        new = lo
        why = (f"{count:,} subnets need /{lo}+, {hosts:,} hosts need /{hi} or less: any mask "
               f"/{lo} to /{hi} works; using /{lo} (most hosts per subnet)")
    elif count is not None:
        bits = (count - 1).bit_length()
        new, why = p + bits, f"{count:,} subnets need {bits} borrowed bits (2^{bits} = {2 ** bits:,})"
    elif hosts is not None:
        new = hosts_to_prefix(hosts, parent.version)
        why = f"{hosts:,} hosts per subnet need /{new}"
    else:
        raise Error("split needs --count, --hosts (or both), or --prefix")
    if not p <= new <= parent.max_prefixlen:
        raise Error(f"/{new} does not fit inside {parent} ({why})")
    total = 2 ** (new - p)
    sample = ipa.ip_network((0, new)) if parent.version == 4 else ipa.ip_network(("::", new))
    size = sample.num_addresses
    head = (f"{parent} -> {total:,} subnets of /{new} ({why})\n"
            f"Each: {size:,} addresses, {usable(sample):,} usable"
            + (f"; mask {sample.netmask}" if parent.version == 4 else "") + "\n\n")
    if nth is not None:
        if not 1 <= nth <= total:
            raise Error(f"--nth must be 1 to {total:,}")
        one = ipa.ip_network((int(parent.network_address) + (nth - 1) * size, new))
        rows_ = subnet_rows([one])
        rows_[0] = (nth,) + rows_[0][1:]
        return head + table(["#", "Subnet", "First usable", "Last usable", "Broadcast", "Usable"], rows_)
    shown = parent.subnets(new_prefix=new)
    return head + limited(islice(shown, limit) if limit else shown, total)


def nibbles(n, bits):
    b = format(n, f"0{bits}b")
    return " ".join(b[i:i + 4] for i in range(0, bits, 4))


def parse_mac(text):
    digits = re.sub(r"[:\-.\s]", "", text.strip().lower())
    if not re.fullmatch(r"[0-9a-f]{12}", digits):
        raise Error(f"bad MAC: {text!r}")
    return int(digits, 16)


def cmd_eui64(mac_text, prefix=None):
    mac = parse_mac(mac_text)
    b = mac.to_bytes(6, "big")
    flipped = bytes([b[0] ^ 0x02]) + b[1:]
    eui = flipped[:3] + b"\xff\xfe" + flipped[3:]
    iid = int.from_bytes(eui, "big")
    groups = ":".join(f"{int.from_bytes(eui[i:i + 2], 'big'):x}" for i in range(0, 8, 2))
    out = [f"EUI-64 interface ID from MAC {':'.join(f'{x:02x}' for x in b)}", "",
           f"1. Split the MAC in half:        {b[:3].hex(':')} | {b[3:].hex(':')}",
           f"2. Insert ff:fe in the middle:   {b[:3].hex(':')}:ff:fe:{b[3:].hex(':')}",
           f"3. Flip bit 7 (U/L) of byte 1:   {b[0]:02x} = {b[0]:08b} -> {flipped[0]:08b} = {flipped[0]:02x}",
           f"4. Interface ID:                 {groups}"]
    if prefix:
        net = parse_net(prefix)
        if net.version != 6 or net.prefixlen > 64:
            raise Error("EUI-64 needs an IPv6 prefix of /64 or shorter, e.g. 2001:db8:acad:1::/64")
        addr = ipa.IPv6Address(int(net.network_address) | iid)
        out.append(f"5. Prefix + interface ID:        {addr}  (in {net.supernet(new_prefix=64) if net.prefixlen < 64 else net})")
    out.append("\nLink-local address:  " + str(ipa.IPv6Address((0xfe80 << 112) | iid)))
    return "\n".join(out)


def cmd_convert(text):
    t = text.strip().lower().replace("_", "")
    if re.fullmatch(r"([0-9a-f]{2}[:\-]){5}[0-9a-f]{2}|([0-9a-f]{4}\.){2}[0-9a-f]{4}", t):
        return f"{text} looks like a MAC address.\n\n" + cmd_eui64(t)
    if ":" in t:
        ip = parse_ip(t.split("/")[0])
        n = int(ip)
        hextets = [(n >> (112 - 16 * i)) & 0xffff for i in range(8)]
        data = [(i + 1, f"{h:04x}", f"{h:x}", f"{h:,}", nibbles(h, 16)) for i, h in enumerate(hextets)]
        return "\n".join([
            f"IPv6 {ip}",
            rows([("Compressed", ip.compressed), ("Expanded", ip.exploded), ("Type", classify(ipa.ip_network(ip))),
                  ("Integer", f"{n:,}"), ("Hex", f"0x{n:032x}")]), "",
            table(["Hextet", "Hex", "Short", "Decimal", "Binary"], data), "",
            "Shorten: drop leading zeros in each hextet, then replace the longest run of",
            "two or more all-zero hextets with :: (only once). 1 hex digit = 4 bits."])
    parts = t.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"[01]{8}", x) for x in parts):
        t = str(ipa.IPv4Address(int("".join(parts), 2)))
        parts = t.split(".")
    if len(parts) == 4:
        ip = parse_ip(t)
        n = int(ip)
        data = [(i + 1, o, f"{int(o):02X}", f"{int(o):08b}") for i, o in enumerate(str(ip).split("."))]
        return "\n".join([
            f"IPv4 {ip}",
            rows([("Integer", f"{n:,}"), ("Hex", f"0x{n:08X}"), ("Binary", ".".join(x[3] for x in data)),
                  ("Type", classify(ipa.ip_network(ip)))]), "",
            table(["Octet", "Decimal", "Hex", "Binary"], data), "",
            "Bit values in an octet: 128 64 32 16 8 4 2 1"])
    alts = []
    try:
        if t.startswith("0x"):
            n, base = int(t[2:], 16), "hex"
        elif t.startswith("0b"):
            n, base = int(t[2:].replace(" ", ""), 2), "binary"
        elif re.fullmatch(r"[01 ]{5,}", t) and " " in t:
            n, base = int(t.replace(" ", ""), 2), "binary"
        elif t.isdigit():
            n, base = int(t), "decimal"
            alts.append(("If you meant hex", t))
            if set(t) <= {"0", "1"}:
                alts.append(("If you meant binary", t))
        elif re.fullmatch(r"[0-9a-f]+", t):
            n, base = int(t, 16), "hex"
        else:
            raise ValueError
    except ValueError:
        raise Error(f"cannot read {text!r}: use 192.168.1.1, 2001:db8::1, 0x2001, 0b1010, 8193 or a MAC") from None
    bits = max(8, -(-n.bit_length() // 4) * 4)
    out = [f"{text} read as {base}", rows(
        [("Decimal", f"{n:,}"), ("Hex", f"0x{n:X}"), ("Binary", f"{nibbles(n, bits)}  ({n.bit_length()} bits)")]
        + ([("As IPv4", str(ipa.IPv4Address(n)))] if n < 2 ** 32 else [])
        + ([("As IPv6", str(ipa.IPv6Address(n)))] if n < 2 ** 128 and n >= 2 ** 32 else []))]
    for label, raw in alts:
        m = int(raw, 16 if "hex" in label else 2)
        out.append(f"  {label}: 0x{raw.upper() if 'hex' in label else raw} = {m:,} decimal = {nibbles(m, max(8, -(-m.bit_length() // 4) * 4))}")
    return "\n".join(out)


def parse_ip_addr(text):
    """Parse `ip -o addr` output into (interface, ip_interface)."""
    found = []
    for line in text.splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet6?\s+(\S+)", line)
        if m:
            found.append((m.group(1).split("@")[0], ipa.ip_interface(m.group(2))))
    return found


def parse_ip_route(text):
    """Parse `ip route show table all` output into (network, device, via, table)."""
    found, seen = [], set()
    for line in text.splitlines():
        f = line.split()
        if not f or f[0] in ("default", "unreachable", "blackhole", "prohibit", "throw", "nat",
                             "local", "broadcast", "anycast", "multicast"):
            continue
        try:
            net = ipa.ip_network(f[0], strict=False)
        except ValueError:
            continue
        dev = f[f.index("dev") + 1] if "dev" in f else "?"
        via = f[f.index("via") + 1] if "via" in f else "direct"
        tbl = f[f.index("table") + 1] if "table" in f else "main"
        if (net, dev) not in seen:
            seen.add((net, dev))
            found.append((net, dev, via, tbl))
    return found


def run_ip(*args):
    import subprocess
    try:
        return subprocess.run(["ip", *args], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        raise Error(f"could not run 'ip {' '.join(args)}' ({e}). Linux only; on Windows use ipconfig / route print.") from None


VPN_DEV = re.compile(r"^(tun|tap|wg|ppp|tailscale|utun)")


def cmd_ifaces(name=None, text=None):
    found = parse_ip_addr(text if text is not None else run_ip("-o", "addr", "show"))
    found = [(d, i) for d, i in found if (name is None or d == name) and not i.ip.is_link_local]
    if not found:
        raise Error(f"no addresses on {name}" if name else "no addresses found")
    data = [(d + ("  (VPN)" if VPN_DEV.match(d) else ""), str(i), str(i.network),
             f"{host_range(i.network)[0]} - {host_range(i.network)[1]}", f"{usable(i.network):,}") for d, i in found]
    out = table(["Interface", "Your IP", "Subnet", "Usable range", "Usable"], data)
    vpn = [i for d, i in found if VPN_DEV.match(d) and i.version == 4]
    if vpn:
        out += ("\n\nVPN is up. Your side of the tunnel: " + ", ".join(str(i.network) for i in vpn)
                + "\nThe exam/target networks are the routes through it: run  subnet routes")
    return out


def cmd_routes(text=None):
    # table all: WireGuard / Tailscale keep their routes in their own table (52), OpenVPN uses main
    if text is None:
        text = run_ip("route", "show", "table", "all") + run_ip("-6", "route", "show", "table", "all")
    found = [r for r in parse_ip_route(text) if not r[0].is_link_local and not r[0].is_multicast]
    if not found:
        raise Error("no routes found")
    data = [(str(n), d + ("  (VPN)" if VPN_DEV.match(d) else ""), v, t, f"{n.num_addresses:,}",
             f"{host_range(n)[0]} - {host_range(n)[1]}") for n, d, v, t in found]
    out = table(["Network", "Interface", "Via", "Table", "Addresses", "Host range"], data)
    vpn = [n for n, d, _, _ in found if VPN_DEV.match(d) and n.version == 4]
    if vpn:
        out += "\n\nReachable through the VPN (check against your rules of engagement first):"
        for n in (n for n in vpn if n.prefixlen < 32):
            out += f"\n  {n}  ->  nmap -sn {n}" if n.num_addresses <= 65536 else f"\n  {n}  (large: sweep in /24 chunks)"
        hosts = [str(n.network_address) for n in vpn if n.prefixlen == 32]
        if hosts:
            out += f"\n  {len(hosts)} single host(s) (VPN peers)  ->  nmap -sn {' '.join(hosts)}"
    return out


def free_space(parent, used):
    free = [parent]
    for u in used:
        nxt = []
        for f in free:
            if u.subnet_of(f):
                nxt += f.address_exclude(u)
            elif not f.subnet_of(u):
                nxt.append(f)
        free = nxt
    return sorted(ipa.collapse_addresses(free))


PLAN_EXAMPLE = """\
# Indent = "inside". A line with hosts= is a VLAN; a line with children is a group.
# Options: hosts=N (devices, the gateway is added for you), vlan=ID, /N (fixed size)
10.0.0.0/16 Campus
  HQ
    Users     vlan=10 hosts=400
    Voice     vlan=20 hosts=200
    Servers   vlan=30 hosts=50
    Mgmt      vlan=99 hosts=20
    WiFi-Guest vlan=50 hosts=300
  Branch-1 /20
    Users     vlan=110 hosts=100
    Voice     vlan=120 hosts=50
    Mgmt      vlan=199 hosts=10
  WAN-links
    HQ-B1     hosts=1
    HQ-ISP    hosts=1
"""


class Node:
    def __init__(self, name, depth, hosts=None, vlan=None, prefix=None):
        self.name, self.depth, self.hosts, self.vlan, self.prefix = name, depth, hosts, vlan, prefix
        self.children, self.net, self.size, self.level, self.parent = [], None, None, 0, None


def parse_plan(text):
    """Indented spec -> (root network, root Node)."""
    stack, root, root_net = [], None, None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip().replace("\t", "    ")
        if not line.strip():
            continue
        depth = len(line) - len(line.lstrip())
        words, attrs = [], {}
        for tok in line.split():
            key, eq, val = tok.partition("=")
            if eq:
                if key not in ("hosts", "vlan") or not val.isdigit():
                    raise Error(f"bad option {tok!r} in line {raw.strip()!r} (use hosts=N, vlan=ID)")
                attrs[key] = int(val)
            elif re.fullmatch(r"/\d{1,3}", tok):
                attrs["prefix"] = int(tok[1:])
            else:
                words.append(tok)
        if root is None:
            if not words:
                raise Error("first line must be the network, e.g. 10.0.0.0/16 Campus")
            root_net = parse_net(words[0], strict=True) if "/" in words[0] else None
            if root_net is None or root_net.version != 4:
                raise Error(f"first line must start with an IPv4 network like 10.0.0.0/16, got {words[0]!r}")
            root = Node(" ".join(words[1:]) or str(root_net), depth)
            stack = [root]
            continue
        if depth <= root.depth:
            raise Error(f"line {raw.strip()!r} must be indented under the network line")
        node = Node(" ".join(words) or "(unnamed)", depth, attrs.get("hosts"), attrs.get("vlan"), attrs.get("prefix"))
        while stack[-1].depth >= depth:
            stack.pop()
        parent = stack[-1]
        if parent.hosts is not None:
            raise Error(f"{parent.name!r} has hosts= so it is a VLAN; it cannot contain {node.name!r}")
        parent.children.append(node)
        node.level, node.parent = parent.level + 1, parent
        stack.append(node)
    if root is None:
        raise Error("empty plan")
    return root_net, root


def size_plan(node, growth=0):
    """Bottom-up: prefix length each node needs."""
    if node.children:
        if node.hosts is not None:
            raise Error(f"{node.name!r} has both hosts= and children")
        total = sum(2 ** (32 - size_plan(c, growth)) for c in node.children)
        need = 32 - (total - 1).bit_length()
        if node.prefix is not None and node.prefix > need:
            raise Error(f"{node.name!r} is /{node.prefix} but its contents need /{need} "
                        f"({total:,} addresses). Make it bigger or remove the /{node.prefix}.")
        node.size = node.prefix if node.prefix is not None else need
    elif node.hosts is not None:
        if node.hosts < 1:
            raise Error(f"{node.name!r}: hosts must be 1 or more")
        need = hosts_to_prefix(math.ceil(node.hosts * (1 + growth / 100)) + 1)  # +1 = the gateway
        if node.prefix is not None and node.prefix > need:
            raise Error(f"{node.name!r} is /{node.prefix} but {node.hosts:,} devices + gateway need /{need}")
        node.size = node.prefix if node.prefix is not None else need
    elif node.prefix is not None:
        node.size = node.prefix  # reserved block, nothing inside yet
    else:
        raise Error(f"{node.name!r} needs hosts=N, a /N size, or lines indented under it")
    if not 0 <= node.size <= 32:
        raise Error(f"{node.name!r}: /{node.size} is not a valid IPv4 prefix")
    return node.size


def place_plan(node, start):
    """Top-down: largest child first, each aligned to its own size (so every group summarises)."""
    node.net = ipa.ip_network((start, node.size))
    ptr = start
    for c in sorted(node.children, key=lambda c: c.size):
        block = 2 ** (32 - c.size)
        ptr = -(-ptr // block) * block
        place_plan(c, ptr)
        ptr += block


def walk(node):
    yield node
    for c in sorted(node.children, key=lambda c: c.net):
        yield from walk(c)


def build_plan(text, growth=0):
    root_net, root = parse_plan(text)
    need = size_plan(root, growth)
    if need < root_net.prefixlen:
        raise Error(f"does not fit: the plan needs /{need} ({2 ** (32 - need):,} addresses) "
                    f"but {root_net} is /{root_net.prefixlen}. Use a bigger network.")
    root.size = root_net.prefixlen
    place_plan(root, int(root_net.network_address))
    warnings, seen = [], {}
    for n in walk(root):
        if n.vlan is None:
            continue
        if not 1 <= n.vlan <= 4094:
            warnings.append(f"VLAN {n.vlan} ({n.name}): valid IDs are 1-4094 (0 and 4095 are reserved)")
        elif n.vlan == 1:
            warnings.append(f"VLAN 1 ({n.name}): the default VLAN; best practice is to not use it for users or management")
        elif 1002 <= n.vlan <= 1005:
            warnings.append(f"VLAN {n.vlan} ({n.name}): 1002-1005 are reserved for legacy FDDI/Token Ring")
        if n.vlan in seen:
            warnings.append(f"VLAN {n.vlan} used twice: {seen[n.vlan]} and {n.name} (fine only if they are on different, unconnected switches)")
        seen.setdefault(n.vlan, n.name)
    for n in walk(root):
        if not n.children and n.hosts is not None and n.size < 22:
            warnings.append(f"{n.name}: /{n.size} is a very large broadcast domain; consider splitting it into several VLANs")
    return root, warnings


def cmd_plan(text, growth=0, config=False):
    root, warnings = build_plan(text, growth)
    rows_ = []
    for n in walk(root):
        name = "  " * n.level + n.name
        net = n.net
        if n.children or n.hosts is None:
            kind = "summary route" if n.children else "reserved"
            rows_.append((name, n.vlan or "-", "-", f"/{net.prefixlen}", str(net), kind, "-", "-", f"{net.num_addresses:,} addr", "-"))
        else:
            gw, last = host_range(net)
            first_client = ipa.ip_address(int(gw) + 1) if net.num_addresses > 2 else gw
            clients = usable(net) - 1
            rows_.append((name, n.vlan or "-", f"{n.hosts:,}", f"/{net.prefixlen}", str(net), str(gw),
                          f"{first_client} - {last}", str(net.broadcast_address) if net.prefixlen < 31 else "-",
                          f"{clients:,}", f"{clients - n.hosts:,}"))
    used = sum(n.net.num_addresses for n in walk(root) if not n.children)
    out = [f"Address plan for {root.net} {root.name}" + (f"  (devices + {growth:g}% growth)" if growth else ""), "",
           table(["Name", "VLAN", "Devices", "Size", "Subnet", "Gateway", "Client range", "Broadcast", "Clients", "Spare"], rows_), "",
           f"Allocated {used:,} of {root.net.num_addresses:,} addresses ({used / root.net.num_addresses:.1%})"]
    for n in walk(root):
        if n.children:
            free = free_space(n.net, [c.net for c in n.children])
            out.append(f"Free in {n.name} ({n.net}): " + (", ".join(map(str, free)) if free else "none"))
    if warnings:
        out += ["", "Warnings:"] + [f"  - {w}" for w in warnings]
    if config:
        out += ["", "! ---- Cisco IOS: VLANs, SVIs (gateways) and DHCP pools ----"]
        group = None
        for n in walk(root):
            if n.children or n.hosts is None or n.vlan is None:
                continue
            if n.parent is not group:
                group = n.parent
                out.append(f"! ===== {group.name} ({group.net}) =====")
            gw, mask, name = host_range(n.net)[0], n.net.netmask, re.sub(r"\W+", "-", n.name).strip("-")
            out += [f"vlan {n.vlan}", f" name {name}", f"interface Vlan{n.vlan}", f" description {n.name} {n.net}",
                    f" ip address {gw} {mask}", " no shutdown", f"ip dhcp excluded-address {gw}",
                    f"ip dhcp pool VLAN{n.vlan}-{name}", f" network {n.net.network_address} {mask}", f" default-router {gw}", "!"]
    return "\n".join(out)


def cmd_vlsm(parent, needs):
    """needs: list of (name, hosts). Largest first, each block aligned to its size."""
    if parent.version != 4:
        raise Error("vlsm is IPv4 only (IPv6: give every LAN a /64)")
    ptr, end = int(parent.network_address), int(parent.broadcast_address)
    plan = []
    for name, n in sorted(needs, key=lambda x: -x[1]):
        p = hosts_to_prefix(n)
        size = 2 ** (32 - p)
        ptr = -(-ptr // size) * size
        if ptr + size - 1 > end:
            used = sum(net.num_addresses for _, _, net in plan)
            raise Error(f"does not fit: {name} needs /{p} ({size:,} addresses) but {parent} has "
                        f"{parent.num_addresses - used:,} addresses left. Use a bigger parent.")
        plan.append((name, n, ipa.ip_network((ptr, p))))
        ptr += size
    data = [(name, f"{n:,}", f"/{net.prefixlen}", str(net), f"{host_range(net)[0]} - {host_range(net)[1]}",
             str(net.broadcast_address), f"{usable(net):,}", f"{usable(net) - n:,}")
            for name, n, net in plan]
    free = free_space(parent, [net for _, _, net in plan])
    used = sum(net.num_addresses for _, _, net in plan)
    out = [f"VLSM plan for {parent} (largest first)", "",
           table(["Name", "Need", "Size", "Subnet", "Usable range", "Broadcast", "Usable", "Spare"], data),
           "", f"Used {used:,} of {parent.num_addresses:,} addresses ({used / parent.num_addresses:.0%})",
           "Free blocks: " + (", ".join(map(str, free)) if free else "none")]
    return "\n".join(out)


def cmd_summarize(nets):
    if len({n.version for n in nets}) > 1:
        raise Error("mix of IPv4 and IPv6")
    exact = list(ipa.collapse_addresses(nets))
    lo = min(n.network_address for n in nets)
    hi = max(n.broadcast_address for n in nets)
    summary = ipa.ip_network(lo)
    while hi not in summary:
        summary = summary.supernet()
    covered = sum(n.num_addresses for n in exact)
    extra = summary.num_addresses - covered
    out = [f"Summary route   {summary}   (mask {summary.netmask})",
           f"Exact blocks    {', '.join(map(str, exact))}"]
    if extra:
        out.append(f"Warning: {summary} also covers {extra:,} addresses you did not list. "
                   "Use the exact blocks if those belong to someone else.")
    else:
        out.append("The summary covers exactly the listed networks, nothing extra.")
    return "\n".join(out)


def cmd_range(a, b):
    if a.version != b.version:
        raise Error("mix of IPv4 and IPv6")
    if a > b:
        a, b = b, a
    blocks = list(ipa.summarize_address_range(a, b))
    total = int(b) - int(a) + 1
    return (f"{a} - {b} = {total:,} addresses in {len(blocks)} CIDR block(s):\n"
            + "\n".join(f"  {n}" for n in blocks))


def cmd_check(args):
    if len(args) == 2:
        ip, net = parse_ip(args[0]), parse_net(args[1])
        if ip.version != net.version:
            raise Error("mix of IPv4 and IPv6")
        verdict = "YES, inside" if ip in net else "NO, outside"
        extra = ""
        if ip in net and net.num_addresses > 2 and net.version == 4:
            if ip == net.network_address:
                extra = " (but it is the network address, not usable)"
            elif ip == net.broadcast_address:
                extra = " (but it is the broadcast address, not usable)"
        return f"{ip} in {net}: {verdict}{extra}"
    if len(args) == 3:
        a, b = parse_iface(args[0], args[2]), parse_iface(args[1], args[2])
        same = a.network == b.network
        return (f"{a.ip} -> {a.network}\n{b.ip} -> {b.network}\n"
                + ("SAME subnet: they talk directly (ARP), no router needed." if same else
                   "DIFFERENT subnets: traffic must go through a router/gateway."))
    raise Error("check needs: IP NETWORK   or   IP1 IP2 /PREFIX|MASK")


def cmd_table(low=8):
    data = []
    for p in range(low, 33):
        net = ipa.ip_network((0, p))
        data.append((f"/{p}", str(net.netmask), str(net.hostmask), f"{net.num_addresses:,}",
                     f"{usable(net):,}", typical_use(net)))
    return table(["CIDR", "Netmask", "Wildcard", "Addresses", "Usable", "Typical use"], data)


def cmd_list(net, force=False):
    if net.num_addresses > 2 ** 20 and not force:
        raise Error(f"{net} has {net.num_addresses:,} addresses; add --force if you really want them")
    first, last = host_range(net)
    return "\n".join(str(ipa.ip_address(i)) for i in range(int(first), int(last) + 1))


COMMANDS = {"plan", "mask", "convert", "eui64", "ifaces", "routes", "explain", "hosts", "split", "vlsm", "summarize", "range", "check", "table", "info"}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 1 and looks_like_mask(argv[0]):
        argv.insert(0, "mask")
    elif argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "info")
    ap = argparse.ArgumentParser(prog="subnet", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("info", help="everything about an IP/prefix (default)")
    s.add_argument("addr", help="IP/prefix, IP/mask, or IP")
    s.add_argument("mask", nargs="?", help="mask, wildcard or /prefix if not in addr")
    s.add_argument("--list", action="store_true", help="print every usable IP, one per line")
    s.add_argument("--force", action="store_true", help="allow --list on huge networks")
    s = sub.add_parser("explain", help="by-hand steps (magic number method)")
    s.add_argument("addr")
    s.add_argument("mask", nargs="?")
    s = sub.add_parser("hosts", help="smallest subnet for N devices")
    s.add_argument("n", type=int)
    s.add_argument("--growth", type=float, default=0, help="extra %% for growth, e.g. 20")
    s.add_argument("--gateways", type=int, default=1, help="router IPs to reserve (default 1)")
    s = sub.add_parser("split", help="split a network into equal subnets")
    s.add_argument("network")
    s.add_argument("--count", type=int, help="number of subnets needed")
    s.add_argument("--hosts", type=int, help="hosts needed per subnet (can combine with --count)")
    s.add_argument("--prefix", type=int, help="new prefix length")
    s.add_argument("--nth", type=int, help="show only subnet number N")
    s.add_argument("--limit", type=int, default=64, help="rows to show (0 = all)")
    s = sub.add_parser("plan", help="VLAN / nested segmentation address plan from an indented file")
    s.add_argument("file", nargs="?", help="plan file, or - for stdin (see --example)")
    s.add_argument("--example", action="store_true", help="print an example plan file")
    s.add_argument("--growth", type=float, default=0, help="extra %% devices on every VLAN")
    s.add_argument("--config", action="store_true", help="also print Cisco VLAN/SVI/DHCP config")
    s = sub.add_parser("vlsm", help="variable-size plan: NAME=HOSTS ...")
    s.add_argument("network")
    s.add_argument("needs", nargs="+", help="e.g. Sales=100 HR=50 WAN=2")
    s = sub.add_parser("summarize", help="summary route / supernet of networks")
    s.add_argument("networks", nargs="+")
    s = sub.add_parser("range", help="IP range to CIDR blocks")
    s.add_argument("start")
    s.add_argument("end")
    s = sub.add_parser("check", help="IP in network? / two IPs same subnet?")
    s.add_argument("args", nargs="+")
    s = sub.add_parser("mask", help="everything a mask gives you: hosts, block size, subnets per class")
    s.add_argument("mask", help="/27, 27, 255.255.255.224 or wildcard 0.0.0.31")
    s = sub.add_parser("convert", help="decimal / hex / binary / IPv4 / IPv6 / MAC conversions")
    s.add_argument("value", nargs="+", help="e.g. 2001:db8::1, 192.168.1.1, 0x2001, 0b1010, 8193")
    s = sub.add_parser("eui64", help="IPv6 EUI-64 interface ID from a MAC")
    s.add_argument("mac")
    s.add_argument("prefix", nargs="?", help="IPv6 /64 prefix, e.g. 2001:db8:acad:1::/64")
    s = sub.add_parser("ifaces", help="your interfaces and their subnets (VPN tun0 too)")
    s.add_argument("name", nargs="?", help="only this interface, e.g. tun0")
    sub.add_parser("routes", help="networks you can reach (what the VPN pushed)")
    s = sub.add_parser("table", help="CIDR cheat table")
    s.add_argument("--all", action="store_true", help="start at /0 instead of /8")
    a = ap.parse_args(argv)
    try:
        if a.cmd is None:
            ap.print_help()
            return 0
        if a.cmd == "info":
            iface = parse_iface(a.addr, a.mask)
            print(cmd_list(iface.network, a.force) if a.list else info(iface))
        elif a.cmd == "explain":
            print(explain(parse_iface(a.addr, a.mask)))
        elif a.cmd == "hosts":
            if a.growth < 0 or a.gateways < 0:
                raise Error("--growth and --gateways cannot be negative")
            print(cmd_hosts(a.n, a.growth, a.gateways))
        elif a.cmd == "split":
            print(cmd_split(parse_net(a.network), a.count, a.prefix, a.hosts, a.limit, a.nth))
        elif a.cmd == "mask":
            print(cmd_mask(a.mask))
        elif a.cmd == "convert":
            print("\n\n".join(cmd_convert(v) for v in a.value))
        elif a.cmd == "eui64":
            print(cmd_eui64(a.mac, a.prefix))
        elif a.cmd == "ifaces":
            print(cmd_ifaces(a.name))
        elif a.cmd == "routes":
            print(cmd_routes())
        elif a.cmd == "plan":
            if a.example:
                print(PLAN_EXAMPLE, end="")
            elif not a.file:
                raise Error("give a plan file (or - for stdin). Start from: subnet plan --example > myplan.txt")
            else:
                if a.growth < 0:
                    raise Error("--growth cannot be negative")
                try:
                    text = sys.stdin.read() if a.file == "-" else open(a.file).read()
                except OSError as e:
                    raise Error(f"cannot read {a.file}: {e.strerror}") from None
                print(cmd_plan(text, a.growth, a.config))
        elif a.cmd == "vlsm":
            needs = []
            for item in a.needs:
                name, _, n = item.rpartition("=")
                if not n.isdigit():
                    raise Error(f"bad need {item!r}: use NAME=HOSTS, e.g. Sales=100")
                needs.append((name or f"LAN{len(needs) + 1}", int(n)))
            print(cmd_vlsm(parse_net(a.network), needs))
        elif a.cmd == "summarize":
            print(cmd_summarize([parse_net(n) for n in a.networks]))
        elif a.cmd == "range":
            print(cmd_range(parse_ip(a.start), parse_ip(a.end)))
        elif a.cmd == "check":
            print(cmd_check(a.args))
        elif a.cmd == "table":
            print(cmd_table(0 if a.all else 8))
    except Error as e:
        print(f"subnet: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
