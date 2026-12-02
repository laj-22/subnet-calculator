"""Tests for subnet.py and the maths inside index.html.  Run: pytest -q"""
import ipaddress as ipa
import json
import math
import random
import re
from itertools import islice
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import subnet as S  # noqa: E402

rnd = random.Random(1337)


def cli(*args):
    r = subprocess.run([sys.executable, str(HERE / "subnet.py"), *args], capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


# ---------- textbook answers (NetAcad / CCNA style) ----------
@pytest.mark.parametrize("addr,net,first,last,bc,hosts", [
    ("192.168.1.130/26", "192.168.1.128/26", "192.168.1.129", "192.168.1.190", "192.168.1.191", 62),
    ("172.16.45.200/20", "172.16.32.0/20", "172.16.32.1", "172.16.47.254", "172.16.47.255", 4094),
    ("10.1.2.3/255.0.0.0", "10.0.0.0/8", "10.0.0.1", "10.255.255.254", "10.255.255.255", 16777214),
    ("192.168.10.77/27", "192.168.10.64/27", "192.168.10.65", "192.168.10.94", "192.168.10.95", 30),
    ("10.10.10.1/30", "10.10.10.0/30", "10.10.10.1", "10.10.10.2", "10.10.10.3", 2),
    ("172.31.255.10/0.0.15.255", "172.31.240.0/20", "172.31.240.1", "172.31.255.254", "172.31.255.255", 4094),
])
def test_textbook(addr, net, first, last, bc, hosts):
    i = S.parse_iface(addr)
    assert str(i.network) == net
    assert tuple(map(str, S.host_range(i.network))) == (first, last)
    assert str(i.network.broadcast_address) == bc
    assert S.usable(i.network) == hosts


def test_rfc3021_edges():
    assert S.usable(ipa.ip_network("10.0.0.0/31")) == 2
    assert S.usable(ipa.ip_network("10.0.0.5/32")) == 1
    assert tuple(map(str, S.host_range(ipa.ip_network("10.0.0.0/31")))) == ("10.0.0.0", "10.0.0.1")


@pytest.mark.parametrize("n,p", [(1, 30), (2, 30), (3, 29), (6, 29), (7, 28), (14, 28), (15, 27), (30, 27),
                                 (31, 26), (62, 26), (63, 25), (126, 25), (127, 24), (254, 24), (255, 23),
                                 (500, 23), (510, 23), (511, 22), (1000, 22), (4094, 20), (65534, 16)])
def test_hosts_to_prefix(n, p):
    assert S.hosts_to_prefix(n) == p


def test_hosts_to_prefix_is_minimal_random():
    for _ in range(2000):
        n = rnd.randint(1, 2 ** 31)
        p = S.hosts_to_prefix(n)
        assert 2 ** (32 - p) - 2 >= n
        assert p == 30 or 2 ** (31 - p) - 2 < n  # one size smaller would not fit


def test_classify():
    c = lambda n: S.classify(ipa.ip_network(n))
    assert "RFC 1918" in c("10.5.0.0/16")
    assert "RFC 1918" in c("172.20.1.0/24")
    assert c("172.32.0.0/24") == "Public"
    assert "APIPA" in c("169.254.3.4/32")
    assert "Carrier-grade" in c("100.64.1.0/24")
    assert "Limited broadcast" in c("255.255.255.255/32")
    assert c("8.8.8.0/24") == "Public"
    assert c("0.0.0.0/0").startswith("Mixed")
    assert "Unique local" in c("fd00::/64")


def test_class_and_borrowed_bits():
    out = S.info(S.parse_iface("192.168.1.130/26"))
    assert "2 bits borrowed -> 4 subnets of /26, this is #3" in out
    assert "B (default /16): 4 bits borrowed -> 16 subnets of /20, this is #3" in S.info(S.parse_iface("172.16.45.200/20"))
    assert "supernet of 4 class C networks" in S.info(S.parse_iface("192.168.0.0/22"))


def test_info_notes_network_and_broadcast():
    assert "is the network address" in S.info(S.parse_iface("10.0.0.64/26"))
    assert "is the broadcast address" in S.info(S.parse_iface("192.168.1.255/23"))
    assert "Note" not in S.info(S.parse_iface("192.168.0.255/23"))  # .0.255 is a valid host in a /23


def test_explain_matches_real_answer_random():
    for _ in range(3000):
        ip = ipa.IPv4Address(rnd.getrandbits(32))
        p = rnd.randint(0, 32)
        iface = ipa.ip_interface(f"{ip}/{p}")
        text = S.explain(iface)
        assert f"Network   {iface.network.network_address}" in text
        assert f"Broadcast {iface.network.broadcast_address}" in text
        if p % 8:
            mask_octet = int(str(iface.netmask).split(".")[p // 8])
            assert f"= {256 - mask_octet}\n" in text


def check_vlsm_plan(parent, needs, text):
    rows = re.findall(r"^(\S+)\s+([\d,]+)\s+/(\d+)\s+(\S+/\d+)", text, re.M)
    assert len(rows) == len(needs)
    nets = []
    for name, need, p, net in rows:
        net = ipa.ip_network(net)
        assert net.subnet_of(parent)
        assert S.usable(net) >= int(need.replace(",", "")) + 0
        assert net.prefixlen == S.hosts_to_prefix(int(need.replace(",", "")))
        nets.append(net)
    for a in range(len(nets)):
        for b in range(a + 1, len(nets)):
            assert not nets[a].overlaps(nets[b])
    free = [ipa.ip_network(x) for x in re.findall(r"\d+\.\d+\.\d+\.\d+/\d+", text.split("Free blocks:")[1])]
    assert sum(n.num_addresses for n in nets + free) == parent.num_addresses
    for f in free:
        assert not any(f.overlaps(n) for n in nets)


def test_vlsm_example():
    parent = ipa.ip_network("192.168.10.0/24")
    needs = [("Sales", 100), ("HR", 50), ("IT", 20), ("WAN1", 2), ("WAN2", 2)]
    text = S.cmd_vlsm(parent, needs)
    assert "Sales  100   /25   192.168.10.0/25" in text
    assert "Free blocks: 192.168.10.232/29, 192.168.10.240/28" in text
    check_vlsm_plan(parent, needs, text)


def test_vlsm_random():
    done = 0
    while done < 300:
        parent = ipa.ip_network(f"10.{rnd.randint(0, 255)}.0.0/{rnd.randint(16, 24)}", strict=False)
        needs = [(f"L{i}", rnd.choice([2, 5, 12, 30, 60, 100, 250, 500, 1000])) for i in range(rnd.randint(1, 8))]
        try:
            text = S.cmd_vlsm(parent, needs)
        except S.Error as e:
            assert "does not fit" in str(e)
            continue
        check_vlsm_plan(parent, needs, text)
        done += 1


def test_vlsm_too_big():
    with pytest.raises(S.Error, match="does not fit"):
        S.cmd_vlsm(ipa.ip_network("192.168.0.0/24"), [("A", 200), ("B", 100)])


def test_summarize_and_range():
    assert "Summary route   192.168.0.0/22" in S.cmd_summarize([ipa.ip_network(f"192.168.{i}.0/24") for i in range(4)])
    out = S.cmd_summarize([ipa.ip_network("10.0.0.0/24"), ipa.ip_network("10.0.2.0/24")])
    assert "10.0.0.0/22" in out and "512 addresses you did not list" in out
    out = S.cmd_range(ipa.ip_address("10.0.0.5"), ipa.ip_address("10.0.0.40"))
    assert "36 addresses in 6 CIDR block(s)" in out


def test_split():
    out = S.cmd_split(ipa.ip_network("192.168.1.0/24"), count=6)
    assert "8 subnets of /27" in out and "192.168.1.224/27" in out
    assert "4 subnets of /18" in S.cmd_split(ipa.ip_network("172.16.0.0/16"), hosts=16000)
    with pytest.raises(S.Error):
        S.cmd_split(ipa.ip_network("10.0.0.0/24"), prefix=20)


def test_hosts_command():
    out = S.cmd_hosts(500, growth=20)
    assert "601 addresses needed" in out and "/22" in out
    assert "/31 gives exactly 2" in S.cmd_hosts(1)
    assert "huge broadcast domain" in S.cmd_hosts(5000)


# ---------- CLI ----------
@pytest.mark.parametrize("args", [
    ["192.168.1.130/26"], ["192.168.1.130", "255.255.255.192"], ["explain", "10.0.0.1/22"],
    ["hosts", "50"], ["split", "10.0.0.0/24", "--prefix", "26"], ["vlsm", "10.0.0.0/24", "A=50", "B=20"],
    ["summarize", "10.0.0.0/24", "10.0.1.0/24"], ["range", "10.0.0.1", "10.0.0.9"],
    ["check", "10.0.0.5", "10.0.0.0/24"], ["check", "10.0.0.5", "10.0.0.99", "/25"], ["table"], ["table", "--all"],
    ["2001:db8::1/64"], ["fe80::1/10"], ["0.0.0.0/0"], ["255.255.255.255/32"],
])
def test_cli_ok(args):
    rc, out, err = cli(*args)
    assert rc == 0 and out and not err


@pytest.mark.parametrize("args", [
    ["1.2.3/24"], ["10.0.0.1/33"], ["10.0.0.1", "255.0.255.0"], ["hosts", "0"], ["split", "10.0.0.0/24", "--prefix", "20"],
    ["vlsm", "10.0.0.0/24", "A=300"], ["vlsm", "10.0.0.0/24", "oops"], ["check", "10.0.0.1"],
    ["summarize", "10.0.0.0/24", "::/0"], ["0.0.0.0/0", "--list"], ["explain", "::1/64"],
])
def test_cli_errors_are_clean(args):
    rc, out, err = cli(*args)
    assert rc == 2 and err.startswith("subnet: ") and "Traceback" not in err


def test_cli_list():
    rc, out, _ = cli("10.0.0.0/29", "--list")
    assert out.split() == [f"10.0.0.{i}" for i in range(1, 7)]


# ---------- HTML calculator maths vs Python ipaddress ----------
NODE_HARNESS = r"""
const fs = require("fs");
const html = fs.readFileSync(process.argv[1], "utf8");
const core = html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const module = { exports: {} };
new Function("module", core)(module);
const S = module.exports;
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const out = {};
const safe = f => { try { return f(); } catch (e) { return { error: e.message }; } };
out.info = cases.info.map(t => safe(() => { const x = S.parseIface(t); return x.v === 6 ? S.info6(x.ip, x.p) : { p: x.p, ...S.info(x.ip, x.p), explain: S.explain(x.ip, x.p) }; }));
out.range = cases.range.map(([a, b]) => S.rangeToCidr(S.parseV4(a), S.parseV4(b)).map(x => S.cidr(x.net, x.p)));
out.summ = cases.summ.map(l => S.summarize(l));
out.hosts = cases.hosts.map(n => S.hostsToPrefix(n));
out.split = cases.split.map(([n, m, v]) => safe(() => S.split(n, m, v, 100000)));
out.vlsm = cases.vlsm.map(([n, needs]) => safe(() => S.vlsm(n, needs)));
out.check = cases.check.map(([a, b, m]) => safe(() => S.check(a, b, m)));
out.bad = cases.bad.map(t => safe(() => S.parseIface(t)).error ? "error" : "parsed");
console.log(JSON.stringify(out, (k, v) => typeof v === "bigint" ? v.toString() : v));
"""


def rand_v4():
    # bias towards private ranges and edges
    return rnd.choice([lambda: rnd.getrandbits(32), lambda: (10 << 24) | rnd.getrandbits(24),
                       lambda: (192 << 24) | (168 << 16) | rnd.getrandbits(16), lambda: 0, lambda: 2 ** 32 - 1])()


@pytest.fixture(scope="module")
def js(tmp_path_factory):
    cases = {"info": [], "range": [], "summ": [], "hosts": [], "split": [], "vlsm": [], "check": [],
             "bad": ["1.2.3", "256.1.1.1", "10.0.0.1/33", "10.0.0.1/255.0.255.0", "", "abc", "1.2.3.4.5",
                     "2001:db8::1::2", "2001:db8::1/129", "10.0.0.1 /24x"]}
    for _ in range(3000):
        ip, p = ipa.IPv4Address(rand_v4()), rnd.randint(0, 32)
        form = rnd.choice(["{ip}/{p}", "{ip} {mask}", "{ip}/{mask}", "{ip}/{wild}"])
        mask = ipa.ip_network((0, p)).netmask
        wild = ipa.ip_network((0, p)).hostmask
        if form == "{ip}/{wild}" and p in (0, 32):
            form = "{ip}/{p}"  # 0.0.0.0 and 255.255.255.255 are ambiguous as wildcards
        cases["info"].append(form.format(ip=ip, p=p, mask=mask, wild=wild))
    for _ in range(300):
        ip = ipa.IPv6Address(rnd.getrandbits(128) if rnd.random() < .5 else (0xfd << 120) | rnd.getrandbits(100))
        cases["info"].append(f"{ip.compressed if rnd.random() < .5 else ip.exploded}/{rnd.randint(0, 128)}")
    cases["info"] += ["::1/128", "::/0", "fe80::1/64", "::ffff:10.0.0.1/128", "2001:db8::/32"]
    for _ in range(1000):
        a, b = rand_v4(), rand_v4()
        if rnd.random() < .7:
            b = min(a + rnd.randint(0, 5000), 2 ** 32 - 1)
        cases["range"].append([str(ipa.IPv4Address(a)), str(ipa.IPv4Address(b))])
    for _ in range(500):
        base = rnd.getrandbits(32)
        cases["summ"].append([str(ipa.IPv4Network(((base + rnd.randint(0, 2 ** 20)) % 2 ** 32, rnd.randint(16, 30)), strict=False))
                              for _ in range(rnd.randint(1, 6))])
    cases["hosts"] = [rnd.randint(1, 2 ** 31) for _ in range(500)] + [1, 2, 3, 254, 255, 2 ** 32 - 2]
    for _ in range(300):
        p = rnd.randint(8, 28)
        net = str(ipa.ip_network((rand_v4(), p), strict=False))
        mode = rnd.choice(["count", "hosts", "prefix"])
        val = {"count": rnd.randint(1, 64), "hosts": rnd.randint(1, 5000), "prefix": rnd.randint(p - 2, 32)}[mode]
        cases["split"].append([net, mode, val])
    for _ in range(300):
        net = str(ipa.ip_network((rand_v4(), rnd.randint(16, 26)), strict=False))
        needs = [{"name": f"L{i}", "hosts": rnd.choice([2, 5, 12, 30, 60, 100, 250, 500, 1000])} for i in range(rnd.randint(1, 8))]
        cases["vlsm"].append([net, needs])
    for _ in range(500):
        a = ipa.IPv4Address(rand_v4())
        p = rnd.randint(0, 32)
        b = ipa.IPv4Address(rnd.choice([int(a) ^ rnd.getrandbits(32 - p) if p < 32 else int(a), rand_v4()]))
        if rnd.random() < .5:
            cases["check"].append([str(a), str(ipa.ip_network((int(b), p), strict=False)), ""])
        else:
            cases["check"].append([str(a), str(b), f"/{p}"])
    f = tmp_path_factory.mktemp("js") / "cases.json"
    f.write_text(json.dumps(cases))
    r = subprocess.run(["node", "-e", NODE_HARNESS, str(HERE / "index.html"), str(f)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    return cases, json.loads(r.stdout)


def test_js_info_matches_python(js):
    cases, out = js
    for text, got in zip(cases["info"], out["info"]):
        addr, _, mask = text.replace(" ", "/").partition("/")
        iface = ipa.ip_interface(f"{addr}/{mask}")
        net = iface.network
        assert "error" not in got, (text, got)
        assert got["network"] == str(net), text
        first, last = S.host_range(net)
        assert (got["first"], got["last"]) == (str(first), str(last)), text
        assert got["type"] == S.classify(net), text
        assert got["use"] == S.typical_use(net), text
        if net.version == 4:
            assert got["mask"] == str(net.netmask) and got["wildcard"] == str(net.hostmask), text
            assert got["usable"] == S.usable(net) and got["total"] == net.num_addresses, text
            assert got["broadcast"] == (str(net.broadcast_address) if net.prefixlen < 31 else None), text
            assert got["prev"] == (None if net.prefixlen == 0 else
                                   S.prev_next(net, -1) if not S.prev_next(net, -1).startswith("none") else None), text
            assert got["next"] == (None if net.prefixlen == 0 else
                                   S.prev_next(net, 1) if not S.prev_next(net, 1).startswith("none") else None), text
            assert got["classText"] in S.info(iface), text
            assert ("Note" in S.info(iface)) == (got["note"] is not None), text
            assert got["explain"]["network"] == str(net.network_address)
            assert got["explain"]["text"].endswith(f"({S.usable(net):,} usable)")
        else:
            assert int(ipa.IPv6Address(got["expanded"])) == int(net.network_address), text


def test_js_range_matches_python(js):
    cases, out = js
    for (a, b), got in zip(cases["range"], out["range"]):
        lo, hi = sorted([ipa.ip_address(a), ipa.ip_address(b)])
        assert got == [str(n) for n in ipa.summarize_address_range(lo, hi)], (a, b)


def test_js_summarize_matches_python(js):
    cases, out = js
    for nets, got in zip(cases["summ"], out["summ"]):
        text = S.cmd_summarize([ipa.ip_network(n) for n in nets])
        assert f"Summary route   {got['summary']} " in text, nets
        assert got["exact"] == [str(n) for n in ipa.collapse_addresses(ipa.ip_network(n) for n in nets)], nets
        assert (got["extra"] > 0) == ("did not list" in text), nets


def test_js_hosts_match_python(js):
    cases, out = js
    for n, got in zip(cases["hosts"], out["hosts"]):
        assert got == S.hosts_to_prefix(n), n


def test_js_split_matches_python(js):
    cases, out = js
    for (net, mode, val), got in zip(cases["split"], out["split"]):
        parent = ipa.ip_network(net)
        try:
            text = S.cmd_split(parent, **{mode: val}, limit=1)
        except S.Error:
            assert "error" in got, (net, mode, val)
            continue
        assert "error" not in got, (net, mode, val, got)
        assert len(got["rows"]) == min(got["total"], 100000)
        expect = list(islice(parent.subnets(new_prefix=got["np"]), 100000))
        assert [r["subnet"] for r in got["rows"]] == [str(n) for n in expect]
        assert f"{got['total']:,} subnets of /{got['np']}" in text


def test_js_vlsm_matches_python(js):
    cases, out = js
    for (net, needs), got in zip(cases["vlsm"], out["vlsm"]):
        try:
            text = S.cmd_vlsm(ipa.ip_network(net), [(n["name"], n["hosts"]) for n in needs])
        except S.Error:
            assert "error" in got, (net, needs)
            continue
        py_rows = re.findall(r"^(\S+)\s+[\d,]+\s+/\d+\s+(\S+/\d+)", text, re.M)
        assert [(r["name"], r["subnet"]) for r in got["plan"]] == py_rows, (net, needs)
        assert "Free blocks: " + (", ".join(got["free"]) or "none") in text


def test_js_check_matches_python(js):
    cases, out = js
    for (a, b, m), got in zip(cases["check"], out["check"]):
        if m:
            na, nb = ipa.ip_interface(f"{a}{m}").network, ipa.ip_interface(f"{b}{m}").network
            assert got["same"] == (na == nb), (a, b, m)
        else:
            assert got["inside"] == (ipa.ip_address(a) in ipa.ip_network(b)), (a, b)


def test_js_rejects_bad_input(js):
    _, out = js
    assert out["bad"] == ["error"] * len(out["bad"])


# ---------- masks, conversions, EUI-64, VPN helpers ----------
def test_mask_mode():
    out = S.cmd_mask("/27")
    assert "2^5 - 2 = 30" in out and "Block size: 256 - 224 = 32" in out
    assert "0, 32, 64, 96, 128, 160, 192, 224" in out
    assert re.search(r"C\s+/24\s+3\s+8\s+6", out)          # 8 subnets, old rule 6
    assert re.search(r"B\s+/16\s+11\s+2,048\s+2,046", out)
    assert S.cmd_mask("255.255.240.0") == S.cmd_mask("20") == S.cmd_mask("0.0.15.255")
    assert "do not subtract 2" in S.cmd_mask("/31")
    with pytest.raises(S.Error):
        S.cmd_mask("255.0.255.0")
    assert S.looks_like_mask("/24") and S.looks_like_mask("255.255.255.0")
    assert not S.looks_like_mask("192.168.1.1") and not S.looks_like_mask("255.0.255.0")


def test_split_count_and_hosts():
    out = S.cmd_split(ipa.ip_network("192.168.1.0/24"), count=5, hosts=25)
    assert "8 subnets of /27" in out and "any mask /27 to /27" in out
    out = S.cmd_split(ipa.ip_network("172.16.0.0/16"), count=100, hosts=200)
    assert "128 subnets of /23" in out and "any mask /23 to /24" in out
    with pytest.raises(S.Error, match="impossible"):
        S.cmd_split(ipa.ip_network("192.168.1.0/24"), count=10, hosts=25)
    out = S.cmd_split(ipa.ip_network("2001:db8:acad::/48"), prefix=64, nth=10)
    assert "2001:db8:acad:9::/64" in out
    assert "10.0.0.224/27" in S.cmd_split(ipa.ip_network("10.0.0.0/24"), prefix=27, nth=8)


def test_convert():
    out = S.cmd_convert("2001:db8:acad:1::1")
    assert "2001:0db8:acad:0001:0000:0000:0000:0001" in out and "0010 0000 0000 0001" in out and "8,193" in out
    assert "Decimal  8,193" in S.cmd_convert("0x2001")
    out = S.cmd_convert("2001")
    assert "Decimal  2,001" in out and "If you meant hex: 0x2001 = 8,193" in out
    assert "Decimal  240" in S.cmd_convert("0b11110000")
    assert "Integer  3,232,235,777" in S.cmd_convert("11000000.10101000.00000001.00000001")
    assert "0xC0A80101" in S.cmd_convert("192.168.1.1")
    assert "21a:2bff:fe3c:4d5e" in S.cmd_convert("00:1a:2b:3c:4d:5e")
    with pytest.raises(S.Error):
        S.cmd_convert("xyz")


def test_eui64_cisco_example():
    out = S.cmd_eui64("FC:99:47:75:CE:E0", "2001:db8:acad:1::/64")
    assert "fe99:47ff:fe75:cee0" in out and "2001:db8:acad:1:fe99:47ff:fe75:cee0" in out
    assert "fe80::fe99:47ff:fe75:cee0" in out
    assert "21a:2bff:fe3c:4d5e" in S.cmd_eui64("001a.2b3c.4d5e")


IP_ADDR = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: wlo1    inet 192.168.8.150/24 brd 192.168.8.255 scope global dynamic wlo1\\       valid_lft 80000sec
2: wlo1    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever
9: tun0    inet 10.10.14.7/23 scope global tun0\\       valid_lft forever preferred_lft forever
"""
IP_ROUTE = """default via 192.168.8.1 dev wlo1 proto dhcp metric 600
10.10.14.0/23 dev tun0 proto kernel scope link src 10.10.14.7
10.10.155.0/24 via 10.10.14.1 dev tun0
172.16.0.0/16 via 10.10.14.1 dev tun0
192.168.8.0/24 dev wlo1 proto kernel scope link src 192.168.8.150
fe80::/64 dev wlo1 proto kernel metric 1024 pref medium
100.116.48.101 dev tailscale0 table 52
100.116.173.67 dev tailscale0 table 52
100.64.0.0/10 dev tailscale0 table 52
local 10.10.14.7 dev tun0 table local proto kernel scope host src 10.10.14.7
broadcast 10.10.15.255 dev tun0 table local proto kernel scope link src 10.10.14.7
172.16.0.0/16 via 10.10.14.1 dev tun0
"""


def test_ifaces_and_routes_parse_vpn():
    out = S.cmd_ifaces(text=IP_ADDR)
    assert "tun0  (VPN)" in out and "10.10.14.0/23" in out and "fe80" not in out
    assert "VPN is up" in out
    assert "tun0" in S.cmd_ifaces("tun0", text=IP_ADDR) and "wlo1" not in S.cmd_ifaces("tun0", text=IP_ADDR)
    out = S.cmd_routes(text=IP_ROUTE)
    assert "nmap -sn 10.10.155.0/24" in out and "nmap -sn 172.16.0.0/16" in out
    assert "default" not in out and "fe80" not in out
    assert "nmap -sn 100.64.0.0/10" not in out and "(large: sweep in /24 chunks)" in out
    assert "2 single host(s) (VPN peers)  ->  nmap -sn 100.116.48.101 100.116.173.67" in out
    assert len(re.findall(r"^172\.16\.0\.0/16 ", out, re.M)) == 1 and "10.10.15.255" not in out  # deduped, local table skipped
    assert re.search(r"100\.116\.48\.101/32\s+tailscale0  \(VPN\)\s+direct\s+52", out)
    with pytest.raises(S.Error):
        S.cmd_ifaces("nope0", text=IP_ADDR)


@pytest.mark.parametrize("args", [["/27"], ["255.255.255.224"], ["mask", "0.0.0.31"], ["convert", "2001:db8::1", "0x2001"],
                                  ["eui64", "fc:99:47:75:ce:e0"], ["ifaces"], ["routes"],
                                  ["split", "192.168.1.0/24", "--count", "5", "--hosts", "25"]])
def test_cli_new_ok(args):
    rc, out, err = cli(*args)
    assert rc == 0 and out and not err


@pytest.mark.parametrize("args", [["/33"], ["mask", "255.0.255.0"], ["convert", "zz"], ["eui64", "12:34"],
                                  ["eui64", "fc:99:47:75:ce:e0", "10.0.0.0/8"], ["split", "10.0.0.0/24"],
                                  ["split", "10.0.0.0/24", "--prefix", "26", "--count", "2"],
                                  ["split", "10.0.0.0/24", "--prefix", "26", "--nth", "9"]])
def test_cli_new_errors_are_clean(args):
    rc, out, err = cli(*args)
    assert rc == 2 and err.startswith("subnet: ") and "Traceback" not in err


NODE_NEW = r"""
const fs = require("fs");
const html = fs.readFileSync(process.argv[1], "utf8");
const core = html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const module = { exports: {} };
new Function("module", core)(module);
const S = module.exports;
const c = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const safe = f => { try { return f(); } catch (e) { return { error: e.message }; } };
const out = {
  conv6: c.conv6.map(t => S.convert(t)),
  convnum: c.convnum.map(t => safe(() => S.convert(t))),
  eui: c.eui.map(([m, p]) => S.eui64(m, p)),
  masks: c.masks.map(p => S.maskInfo(p)),
  maskonly: c.maskonly.map(t => S.parseMaskOnly(t)),
  split: c.split.map(([n, m, v, v2]) => safe(() => S.split(n, m, v, 50, v2))),
};
console.log(JSON.stringify(out, (k, v) => typeof v === "bigint" ? v.toString() : v));
"""


@pytest.fixture(scope="module")
def js_new(tmp_path_factory):
    r2 = random.Random(7)
    c = {"conv6": [], "convnum": ["0x2001", "2001", "0b1010", "1010 1010", "ff", "0", "4294967295", "4294967296", "zz"],
         "eui": [], "masks": list(range(33)),
         "maskonly": ["/27", "/0", "/32", "/33", "255.255.255.0", "255.0.255.0", "192.168.1.1", "255.255.255.255", "10.0.0.0/24"],
         "split": []}
    for _ in range(300):
        ip = ipa.IPv6Address(r2.getrandbits(128) >> r2.choice([0, 0, 64, 80, 100]))
        c["conv6"].append(ip.compressed if r2.random() < .5 else ip.exploded)
    for _ in range(200):
        mac = ":".join(f"{r2.getrandbits(8):02x}" for _ in range(6))
        c["eui"].append([mac, f"2001:db8:{r2.getrandbits(16):x}:{r2.getrandbits(16):x}::/64"])
    for _ in range(300):
        if r2.random() < .5:
            p = r2.randint(32, 60)
            net = str(ipa.IPv6Network((r2.getrandbits(128), p), strict=False))
            c["split"].append([net, "prefix", r2.randint(p, min(p + 20, 128)), 0])
        else:
            p = r2.randint(8, 26)
            net = str(ipa.IPv4Network((r2.getrandbits(32), p), strict=False))
            c["split"].append([net, "both", r2.randint(1, 64), r2.randint(1, 4000)])
    f = tmp_path_factory.mktemp("jsn") / "c.json"
    f.write_text(json.dumps(c))
    r = subprocess.run(["node", "-e", NODE_NEW, str(HERE / "index.html"), str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    return c, json.loads(r.stdout)


def test_js_convert_v6(js_new):
    c, out = js_new
    for t, got in zip(c["conv6"], out["conv6"]):
        ip = ipa.IPv6Address(t)
        assert int(ipa.IPv6Address(got["compressed"])) == int(ip) and got["expanded"] == ip.exploded, t
        if not ip.ipv4_mapped:
            assert got["compressed"] == ip.compressed, t
        assert int(got["hex"], 16) == int(ip) and int(got["integer"].replace(",", "")) == int(ip)
        assert [h["dec"] for h in got["hextets"]] == [int(x, 16) for x in ip.exploded.split(":")]
        assert all(h["bin"].replace(" ", "") == format(h["dec"], "016b") for h in got["hextets"])
        py = S.cmd_convert(t)
        assert ip.exploded in py


def test_js_convert_numbers(js_new):
    c, out = js_new
    for t, got in zip(c["convnum"], out["convnum"]):
        if t == "zz":
            assert "error" in got
            continue
        py = S.cmd_convert(t)
        assert f"Decimal  {got['dec']}" in py, t
        assert f"Hex      {got['hex']}" in py, t
        assert got["bin"] in py, t
        for a in got["alts"]:
            assert f"= {a['dec']} decimal = {a['bin']}" in py, t


def test_js_eui64(js_new):
    c, out = js_new
    for (mac, pfx), got in zip(c["eui"], out["eui"]):
        py = S.cmd_eui64(mac, pfx)
        assert f"Interface ID:                 {got['iid']}" in py, mac
        assert f"Prefix + interface ID:        {got['address']}" in py, mac
        assert got["linkLocal"] in py


def test_js_mask(js_new):
    c, out = js_new
    for p, got in zip(c["masks"], out["masks"]):
        py = S.cmd_mask(f"/{p}")
        assert py.startswith(f"Mask /{p} = {got['mask']}  (wildcard {got['wildcard']})")
        if got["block"]:
            assert f"= {got['block']}\n" in py.replace("   Subnets", "\n") or f"= {got['block']}" in py
        for cl in got["classes"]:
            if cl["borrowed"] is not None:
                assert re.search(rf"{cl['cls']}\s+/{cl['def']}\s+{cl['borrowed']}\s+{cl['subnets']:,}\b", py), (p, cl)
    assert out["maskonly"] == [27, 0, 32, None, 24, None, None, 32, None]


def test_js_split_v6_and_both(js_new):
    c, out = js_new
    for (net, mode, v, v2), got in zip(c["split"], out["split"]):
        parent = ipa.ip_network(net)
        kw = {"prefix": v} if mode == "prefix" else {"count": v, "hosts": v2}
        try:
            py = S.cmd_split(parent, **kw, limit=50)
        except S.Error:
            assert "error" in got, (net, kw, got)
            continue
        assert "error" not in got, (net, kw, got)
        expect = [str(n) for n in islice(parent.subnets(new_prefix=got["np"]), 50)]
        assert [r["subnet"] for r in got["rows"]] == expect, (net, kw)
        assert f"subnets of /{got['np']} " in py


# ---------- VLAN / nested segmentation plan ----------
def test_plan_example():
    out = S.cmd_plan(S.PLAN_EXAMPLE, config=True)
    assert re.search(r"^  Branch-1\s+-\s+-\s+/20\s+10\.0\.0\.0/20\s+summary route", out, re.M)
    assert re.search(r"^  HQ\s+-\s+-\s+/21\s+10\.0\.16\.0/21\s+summary route", out, re.M)
    assert re.search(r"^    Users\s+10\s+400\s+/23\s+10\.0\.16\.0/23\s+10\.0\.16\.1\s+10\.0\.16\.2 - 10\.0\.17\.254", out, re.M)
    assert "interface Vlan10\n description Users 10.0.16.0/23\n ip address 10.0.16.1 255.255.254.0" in out
    assert "! ===== HQ (10.0.16.0/21) =====" in out
    assert "Free in WAN-links (10.0.24.0/29): none" in out


def test_plan_growth_and_gateway():
    # 29 devices + gateway = 30 -> /27; 30 + gateway = 31 -> /26; 29 + 10% = 32 + 1 -> /26
    assert re.search(r"A\s+10\s+29\s+/27", S.cmd_plan("10.0.0.0/24 X\n  A vlan=10 hosts=29"))
    assert re.search(r"A\s+10\s+30\s+/26", S.cmd_plan("10.0.0.0/24 X\n  A vlan=10 hosts=30"))
    assert re.search(r"A\s+10\s+29\s+/26", S.cmd_plan("10.0.0.0/24 X\n  A vlan=10 hosts=29", growth=10))


@pytest.mark.parametrize("spec,msg", [
    ("10.0.0.0/24 X\n  A hosts=300", "does not fit"),
    ("10.0.0.0/16 X\n  Site /24\n    A hosts=300", "contents need"),
    ("10.0.0.0/16 X\n  A hosts=10\n    B hosts=5", "cannot contain"),
    ("10.0.0.0/16 X\n  A colour=red", "bad option"),
    ("10.0.0.0/16 X\nA hosts=5", "indented"),
    ("hello", "first line"),
    ("10.0.0.5/16 X\n  A hosts=5", "bad network"),
    ("10.0.0.0/16 X\n  A", "needs hosts"),
    ("10.0.0.0/16 X\n  A hosts=0", "1 or more"),
    ("", "empty"),
])
def test_plan_errors(spec, msg):
    with pytest.raises(S.Error, match=msg):
        S.cmd_plan(spec)


def test_plan_vlan_warnings():
    out = S.cmd_plan("10.0.0.0/16 X\n  A vlan=1 hosts=5\n  B vlan=1003 hosts=5\n  C vlan=5000 hosts=5\n  D vlan=20 hosts=5\n  E vlan=20 hosts=5\n  F hosts=3000")
    for w in ["VLAN 1 (A)", "VLAN 1003", "VLAN 5000", "VLAN 20 used twice", "F: /20 is a very large broadcast domain"]:
        assert w in out


def rand_plan(r, depth=0, indent="  "):
    lines = []
    for i in range(r.randint(1, 4 if depth < 2 else 5)):
        name = f"N{depth}{i}{r.randint(0, 99)}"
        if depth < 3 and r.random() < .4:
            fixed = f" /{r.randint(16, 26)}" if r.random() < .2 else ""
            lines.append(f"{indent * (depth + 1)}{name}{fixed}")
            lines += rand_plan(r, depth + 1, indent)
        else:
            vlan = f" vlan={r.randint(1, 4100)}" if r.random() < .8 else ""
            lines.append(f"{indent * (depth + 1)}{name}{vlan} hosts={r.choice([1, 2, 5, 12, 30, 60, 100, 250, 500, 1000, 3000])}")
    return lines


def plan_specs(seed, n):
    r = random.Random(seed)
    return [f"{ipa.IPv4Network((r.getrandbits(32), r.randint(8, 22)), strict=False)} Org\n" + "\n".join(rand_plan(r)) for _ in range(n)]


def test_plan_random_properties():
    ok = 0
    for spec in plan_specs(11, 400):
        try:
            root, _ = S.build_plan(spec, growth=0)
        except S.Error as e:
            assert "does not fit" in str(e) or "contents need" in str(e)
            continue
        ok += 1
        for n in S.walk(root):
            assert int(n.net.network_address) % n.net.num_addresses == 0  # aligned
            for c in n.children:
                assert c.net.subnet_of(n.net)
            kids = [c.net for c in n.children]
            assert all(not a.overlaps(b) for i, a in enumerate(kids) for b in kids[i + 1:])
            if not n.children and n.hosts is not None:
                assert S.usable(n.net) - 1 >= n.hosts
                assert n.net.prefixlen == S.hosts_to_prefix(n.hosts + 1)  # smallest that fits
    assert ok > 100


NODE_PLAN = r"""
const fs = require("fs");
const html = fs.readFileSync(process.argv[1], "utf8");
const core = html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const module = { exports: {} };
new Function("module", core)(module);
const S = module.exports;
const specs = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(specs.map(([t, g]) => { try { const r = S.plan(t, g); r.config = S.planConfig(r); return r; } catch (e) { return { error: e.message }; } })));
"""


def test_js_plan_matches_python(tmp_path):
    specs = [[s, random.Random(i).choice([0, 0, 20])] for i, s in enumerate(plan_specs(23, 300))]
    specs += [[S.PLAN_EXAMPLE, 0], ["10.0.0.0/24 X\n  A hosts=300", 0], ["hello", 0], ["10.0.0.0/16 X\n  A colour=red", 0]]
    f = tmp_path / "plans.json"
    f.write_text(json.dumps(specs))
    r = subprocess.run(["node", "-e", NODE_PLAN, str(HERE / "index.html"), str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    for (spec, g), got in zip(specs, json.loads(r.stdout)):
        try:
            root, warnings = S.build_plan(spec, g)
            py = S.cmd_plan(spec, g, config=True)
        except S.Error:
            assert "error" in got, spec
            continue
        assert "error" not in got, (spec, got)
        nodes = list(S.walk(root))
        assert [(x["name"], x["subnet"]) for x in got["rows"]] == [(n.name, str(n.net)) for n in nodes], spec
        for x, n in zip(got["rows"], nodes):
            if x["kind"] == "vlan":
                assert x["gateway"] == str(S.host_range(n.net)[0]) and x["clients"] == S.usable(n.net) - 1
        assert got["warnings"] == warnings, spec
        for fr in got["free"]:
            assert f"Free in {fr['name']} ({fr['net']}): " + (", ".join(fr["free"]) or "none") in py
        assert got["config"] in py


# ---------- practice questions: every answer recomputed independently in Python ----------
NODE_PRACTICE = r"""
const fs = require("fs");
const html = fs.readFileSync(process.argv[1], "utf8");
const core = html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const module = { exports: {} };
new Function("module", core)(module);
const S = module.exports;
const out = [];
for (const level of ["easy", "medium", "hard"])
  for (let seed = 1; seed <= +process.argv[2]; seed++) {
    const q = S.question(seed, undefined, level);
    const alt = [];
    if (q.kind === "prefix") alt.push(q.answer.slice(1), (() => { const p = +q.answer.slice(1); return S.v4(S.maskOf(p)); })());
    if (q.kind === "cidr" && !q.requirePrefix) alt.push(q.answer.split("/")[0]);
    if (q.kind === "int") alt.push(BigInt(q.answer).toLocaleString("en-US"));
    if (q.kind === "hex") alt.push("0x" + q.answer.toLowerCase());
    if (q.kind === "v6exact") alt.push(q.answer.toUpperCase());
    out.push({ ...q, own: S.checkAnswer(q, q.answer).ok, alts: alt.map(a => [a, S.checkAnswer(q, a).ok]),
      trapResults: q.traps.map(t => S.checkAnswer(q, t.v)),
      v6note: q.params.addr ? S.checkAnswer(q, q.params.addr) : null, wrong: S.checkAnswer(q, q.kind === "choice" ? "zzz" : "1.2.3.4").ok });
  }
console.log(JSON.stringify(out));
"""


def expected_answer(q):
    g, P = q["gen"], q["params"]
    if g in ("network", "broadcast", "first", "last"):
        net = ipa.ip_interface(f"{P['ip']}/{P['p']}").network
        first, last = S.host_range(net)
        return str({"network": net.network_address, "broadcast": net.broadcast_address, "first": first, "last": last}[g])
    if g == "hosts":
        return str(2 ** (32 - P["p"]) - 2)
    if g == "validhost":
        net = ipa.ip_interface(f"{P['ip']}/{P['p']}").network
        ip = ipa.ip_address(P["ip"])
        return "Network address" if ip == net.network_address else "Broadcast address" if ip == net.broadcast_address else "Usable host"
    if g == "samesubnet":
        same = ipa.ip_interface(f"{P['a']}/{P['p']}").network == ipa.ip_interface(f"{P['b']}/{P['p']}").network
        return "Yes" if same else "No"
    n = ipa.ip_network((0, P["p"])) if "p" in P and g in ("todotted", "tocidr", "wildcard", "blocksize") else None
    if g == "todotted":
        return str(n.netmask)
    if g == "tocidr":
        return f"/{P['p']}"
    if g == "wildcard":
        return str(n.hostmask)
    if g == "blocksize":
        return str(256 - int(str(n.netmask).split(".")[P["p"] // 8]))
    if g == "needhosts":
        return f"/{S.hosts_to_prefix(P['n'])}"
    if g in ("needsubnets", "both"):
        parent = ipa.ip_network(P["net"])
        new = parent.prefixlen + math.ceil(math.log2(P["count"]))
        if g == "both":
            assert S.usable(ipa.ip_network((0, new))) >= P["hosts"]
        return f"/{new}"
    if g == "nthsubnet":
        return str(next(islice(ipa.ip_network(P["net"]).subnets(new_prefix=P["np"]), P["k"] - 1, None)))
    if g == "classful":
        return str(2 ** (P["p"] - {"A": 8, "B": 16, "C": 24}[P["cls"]]))
    if g == "summary":
        nets = [ipa.ip_network(x) for x in P["nets"]]
        exact = list(ipa.collapse_addresses(nets))
        assert len(exact) == 1  # the listed networks are exactly one block
        return str(exact[0])
    if g == "dec2bin":
        return format(P["n"], "08b")
    if g in ("bin2dec", "hex2dec"):
        return str(P["n"])
    if g == "dec2hex":
        return format(P["n"], "X")
    if g == "v6compress":
        return ipa.IPv6Address(P["addr"]).compressed
    if g == "v6expand":
        return ipa.IPv6Address(P["addr"]).exploded
    if g == "eui64":
        b = bytes.fromhex(P["mac"].replace(":", ""))
        iid = int.from_bytes(bytes([b[0] ^ 2]) + b[1:3] + b"\xff\xfe" + b[3:], "big")
        return str(ipa.IPv6Address(int(ipa.ip_network(P["pfx"]).network_address) | iid))
    if g == "v6count":
        return str(2 ** (64 - P["p"]))
    if g == "v6nth":
        return str(next(islice(ipa.ip_network(P["base"]).subnets(new_prefix=P["np"]), P["k"] - 1, None)))
    raise AssertionError(f"no checker for {g}")


@pytest.fixture(scope="module")
def practice():
    r = subprocess.run(["node", "-e", NODE_PRACTICE, str(HERE / "index.html"), "1500"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout)


def test_practice_answers_are_correct(practice):
    gens = set()
    for q in practice:
        gens.add(q["gen"])
        want = expected_answer(q)
        got = q["answer"]
        if q["kind"] in ("v6", "v6net"):
            assert ipa.ip_interface(got).ip == ipa.ip_interface(want).ip if "/" not in want else ipa.ip_network(got) == ipa.ip_network(want), q
        else:
            assert got == want, (q["gen"], q["text"], got, want)
    assert gens == {g for t in ["network", "broadcast", "first", "last", "hosts", "validhost", "samesubnet", "todotted",
                                "tocidr", "wildcard", "blocksize", "needhosts", "needsubnets", "both", "nthsubnet",
                                "classful", "summary", "dec2bin", "bin2dec", "hex2dec", "dec2hex", "v6compress",
                                "v6expand", "eui64", "v6count", "v6nth"] for g in [t]}


def test_practice_checker_accepts_right_and_rejects_wrong(practice):
    for q in practice:
        assert q["own"], q
        for alt, ok in q["alts"]:
            assert ok, (q["gen"], q["answer"], alt)
        assert not q["wrong"], q
        for t, res in zip(q["traps"], q["trapResults"]):
            assert not res["ok"] and res.get("note") == t["why"], (q["gen"], q["answer"], t, res)


def test_practice_has_explanations_and_traps(practice):
    from collections import defaultdict
    trapped = defaultdict(int)
    for q in practice:
        assert len(q["explain"]) > 40 and q["text"]
        trapped[q["gen"]] += bool(q["traps"])
    for g, n in trapped.items():
        if g not in ("v6compress", "v6expand"):  # these diagnose the typed form instead (below)
            assert n > 0, f"{g} never offers a mistake explanation"
    for q in practice:
        if q["gen"] in ("v6compress", "v6expand") and q["params"]["addr"].lower() != q["answer"]:
            assert not q["v6note"]["ok"] and q["v6note"]["note"], q  # copying the question back gets a reason


def test_practice_levels_respect_ranges(practice):
    for q in practice:
        P = q["params"]
        if q["level"] == "easy" and "ip" in P and q["gen"] in ("network", "broadcast", "first", "last"):
            assert P["ip"].startswith("192.168.") and 24 <= P["p"] <= 30
        if "p" in P and q["gen"] in ("network", "broadcast", "first", "last", "hosts"):
            assert 8 <= P["p"] <= 30


# ---------- the real page in headless Chrome ----------
UI_TEST = r"""<script>
(function () {
  const out = { errors: [], tabs: 0, examples: 0, right: 0, trapsShown: 0, asked: 0, overflow: 0, empty: [] };
  window.addEventListener("error", e => out.errors.push(String(e.message)));
  try {
    for (const b of document.querySelectorAll("#tabs button")) {
      b.click(); out.tabs++;
      const sec = document.getElementById(b.dataset.id);
      if (sec.hidden) out.errors.push("tab did not open: " + b.textContent);
      for (const ex of sec.querySelectorAll(".ex button")) { ex.click(); out.examples++; }
      if (sec.querySelector(".err")) out.errors.push("error shown in " + b.textContent + ": " + sec.querySelector(".err").textContent);
      if (!sec.textContent.trim()) out.empty.push(b.textContent);
    }
    document.querySelector('#tabs button[data-id="t-practice"]').click();
    for (const lv of ["easy", "medium", "hard"]) {
      document.getElementById("pr-level").value = lv;
      for (let i = 0; i < 150; i++) {
        prNext(); out.asked++;
        const q = pr.q;
        const answer = (v) => {
          if (q.choices) [...document.querySelectorAll("#pr-ans .choices button")].find(x => x.textContent === v).click();
          else { document.getElementById("pr-in").value = v; document.getElementById("pr-check").click(); }
        };
        answer(q.answer);
        if (document.querySelector("#pr-fb .yes")) out.right++; else out.errors.push("right answer not accepted: " + q.text + " / " + q.answer);
        if (q.traps.length) {
          prNext(); const q2 = pr.q;
          if (q2.traps.length) {
            if (q2.choices) [...document.querySelectorAll("#pr-ans .choices button")].find(x => x.textContent === q2.traps[0].v).click();
            else { document.getElementById("pr-in").value = q2.traps[0].v; document.getElementById("pr-check").click(); }
            const fb = document.getElementById("pr-fb").textContent;
            if (fb.includes("Your mistake") && fb.includes(q2.traps[0].why)) out.trapsShown++; else out.errors.push("trap not explained: " + q2.text);
          }
        }
      }
    }
    for (const b of document.querySelectorAll("#tabs button")) {
      b.click();
      if (document.documentElement.scrollWidth > window.innerWidth + 1) out.overflow++;
    }
  } catch (e) { out.errors.push("exception: " + e.message); }
  const pre = document.createElement("pre"); pre.id = "uitest"; pre.textContent = JSON.stringify(out); document.body.append(pre);
})();
</script></body>"""

CHROME = next((c for c in ("google-chrome", "chromium", "chromium-browser") if __import__("shutil").which(c)), None)


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium installed")
@pytest.mark.parametrize("width", [1200, 390])
def test_page_in_real_browser(tmp_path, width):
    page = tmp_path / "ui.html"
    page.write_text((HERE / "index.html").read_text().replace("</body>", UI_TEST, 1))
    r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox", f"--window-size={width},900",
                        "--virtual-time-budget=20000", "--dump-dom", page.as_uri()], capture_output=True, text=True, timeout=180)
    m = re.search(r'<pre id="uitest">(.*?)</pre>', r.stdout, re.S)
    assert m, r.stderr[-1500:]
    import html as htmllib
    out = json.loads(htmllib.unescape(m.group(1)))
    assert out["errors"] == [], out["errors"][:5]
    assert out["tabs"] == 12 and out["examples"] >= 20 and not out["empty"]
    assert out["right"] == out["asked"] == 450
    assert out["trapsShown"] > 200
    assert out["overflow"] == 0, f"page scrolls sideways on {out['overflow']} tab(s) at {width}px"
