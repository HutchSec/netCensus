"""Unit tests for the parsers in netcensus.py.

Run with:  python -m unittest discover -s tests
These tests do not touch the network.
"""
import ipaddress
import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import netcensus as ni  # noqa: E402


WINDOWS_ARP = """
Interface: 192.168.1.50 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           a0-b1-c2-d3-e4-f5     dynamic
  192.168.1.20          00-1b-21-3a-4b-5c     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""

LINUX_NEIGH = """192.168.1.1 dev eth0 lladdr a0:b1:c2:d3:e4:f5 REACHABLE
192.168.1.20 dev eth0 lladdr 00:1b:21:3a:4b:5c STALE
192.168.1.33 dev eth0  FAILED
192.168.1.34 dev eth0  INCOMPLETE
"""

PROC_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         a0:b1:c2:d3:e4:f5     *        eth0
192.168.1.40     0x1         0x0         00:00:00:00:00:00     *        eth0
"""

MAC_ARP = """? (192.168.1.1) at a0:b1:c2:d3:e4:f5 on en0 ifscope [ethernet]
? (192.168.1.20) at 0:1b:21:3a:4b:5c on en0 ifscope [ethernet]
? (192.168.1.30) at (incomplete) on en0 ifscope [ethernet]
"""

IPCONFIG_ALL = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : WS-FRONT-01
   Primary Dns Suffix  . . . . . . . :

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Intel(R) Ethernet Connection
   Physical Address. . . . . . . . . : 3C-52-82-11-22-33
   DHCP Enabled. . . . . . . . . . . : No
   IPv4 Address. . . . . . . . . . . : 10.20.30.15(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.254.0
   Default Gateway . . . . . . . . . : 10.20.30.1
   DHCPv6 Client DUID. . . . . . . . : 00-01-00-01-2A-BB-CC-DD-3C-52-82-11-22-33
"""

LINUX_IP_ADDR = """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP
    link/ether 52:54:00:ab:cd:ef brd ff:ff:ff:ff:ff:ff
    inet 172.16.5.9/20 brd 172.16.15.255 scope global eth0
"""

MAC_IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether f0:18:98:aa:bb:cc
\tinet 192.168.0.42 netmask 0xffffff00 broadcast 192.168.0.255
"""


def nbstat_packet(names, mac=b"\x00\x1b\x21\x3a\x4b\x5c"):
    """Build a fake NetBIOS node-status response."""
    hdr = struct.pack(">HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0)
    rrname = b"\x20" + b"CK" + b"A" * 30 + b"\x00"
    body = bytes([len(names)])
    for name, suffix, group in names:
        body += name.ljust(15).encode() + bytes([suffix]) + struct.pack(">H", 0x8400 if group else 0x0400)
    body += mac + b"\x00" * 40
    return hdr + rrname + struct.pack(">HHIH", 0x21, 1, 0, len(body)) + body


class TestTargets(unittest.TestCase):
    def test_cidr(self):
        ips = ni.parse_targets(["192.168.1.0/30"])
        self.assertEqual([str(i) for i in ips], ["192.168.1.1", "192.168.1.2"])

    def test_short_range_and_full_range(self):
        self.assertEqual(len(ni.parse_targets(["10.0.0.1-10"])), 10)
        self.assertEqual(len(ni.parse_targets(["10.0.0.250-10.0.1.5"])), 12)

    def test_single_and_dedupe(self):
        ips = ni.parse_targets(["10.0.0.5", "10.0.0.5/32", "10.0.0.4-5"])
        self.assertEqual([str(i) for i in ips], ["10.0.0.4", "10.0.0.5"])

    def test_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# office\n10.1.1.1-3\n10.1.2.0/30  # printers\n")
        try:
            self.assertEqual(len(ni.parse_targets(["@" + f.name])), 5)
        finally:
            os.unlink(f.name)

    def test_bad_range(self):
        with self.assertRaises(ValueError):
            ni.parse_targets(["10.0.0.9-3"])


class TestPorts(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(ni.parse_ports("80, 22,8000-8002"), [22, 80, 8000, 8001, 8002])
        self.assertEqual(ni.parse_ports("none"), [])
        self.assertIn(5000, ni.parse_ports("+5000"))
        self.assertIn(445, ni.parse_ports("+5000"))
        with self.assertRaises(ValueError):
            ni.parse_ports("70000")


class TestArp(unittest.TestCase):
    expected = {"192.168.1.1": "A0:B1:C2:D3:E4:F5", "192.168.1.20": "00:1B:21:3A:4B:5C"}

    def test_windows(self):
        self.assertEqual(ni.parse_arp_output(WINDOWS_ARP), self.expected)

    def test_linux(self):
        self.assertEqual(ni.parse_arp_output(LINUX_NEIGH), self.expected)

    def test_proc(self):
        self.assertEqual(ni.parse_arp_output(PROC_ARP), {"192.168.1.1": "A0:B1:C2:D3:E4:F5"})

    def test_macos(self):
        self.assertEqual(ni.parse_arp_output(MAC_ARP), self.expected)


class TestInterface(unittest.TestCase):
    def test_windows(self):
        self.assertEqual(ni.parse_interface_info(IPCONFIG_ALL, "10.20.30.15"), (23, "3C:52:82:11:22:33"))

    def test_linux(self):
        self.assertEqual(ni.parse_interface_info(LINUX_IP_ADDR, "172.16.5.9"), (20, "52:54:00:AB:CD:EF"))

    def test_macos(self):
        self.assertEqual(ni.parse_interface_info(MAC_IFCONFIG, "192.168.0.42"), (24, "F0:18:98:AA:BB:CC"))

    def test_missing(self):
        self.assertEqual(ni.parse_interface_info(MAC_IFCONFIG, "10.9.9.9"), (None, ""))


class TestNetbios(unittest.TestCase):
    def test_parse(self):
        pkt = nbstat_packet([("WS-SALES-04", 0x00, False), ("DEALERSHIP", 0x00, True),
                             ("WS-SALES-04", 0x20, False), ("JSMITH", 0x03, False)])
        r = ni.parse_nbstat(pkt)
        self.assertEqual(r["name"], "WS-SALES-04")
        self.assertEqual(r["group"], "DEALERSHIP")
        self.assertEqual(r["user"], "JSMITH")
        self.assertEqual(r["mac"], "00:1B:21:3A:4B:5C")

    def test_samba_zero_mac(self):
        r = ni.parse_nbstat(nbstat_packet([("NAS01", 0x00, False)], mac=b"\x00" * 6))
        self.assertEqual((r["name"], r["mac"]), ("NAS01", ""))

    def test_garbage(self):
        self.assertIsNone(ni.parse_nbstat(b"\x00" * 10))

    def test_query_shape(self):
        q = ni.build_nbstat_query(1)
        self.assertEqual(len(q), 50)
        self.assertEqual(q[-4:], b"\x00\x21\x00\x01")


class TestHelpers(unittest.TestCase):
    def test_mac(self):
        self.assertEqual(ni.normalize_mac("0:1b:2:3a:4b:5c"), "00:1B:02:3A:4B:5C")
        self.assertTrue(ni.is_locally_administered("DA:A1:19:00:00:01"))
        self.assertFalse(ni.is_locally_administered("00:1B:21:00:00:01"))
        self.assertFalse(ni.is_usable_mac("01:00:5E:00:00:16"))

    def test_ranges(self):
        ips = [ipaddress.IPv4Address(f"10.0.0.{i}") for i in (1, 2, 3, 7, 9, 10)]
        self.assertEqual(ni.compress_ranges(ips), ["10.0.0.1-3", "10.0.0.7", "10.0.0.9-10"])

    def test_vendor_lookup(self):
        db = {"001B21": "Intel Corporate", "70B3D5123": "Small Co"}
        self.assertEqual(ni.lookup_vendor("00:1B:21:3A:4B:5C", db), "Intel Corporate")
        self.assertEqual(ni.lookup_vendor("70:B3:D5:12:3F:00", db), "Small Co")

    def test_guess(self):
        gw = "10.0.0.1"
        self.assertEqual(ni.guess_device(ni.Host(ip=gw), gw), "Router / gateway")
        self.assertEqual(ni.guess_device(ni.Host(ip="10.0.0.9", open_ports=[9100]), gw), "Printer")
        self.assertEqual(ni.guess_device(ni.Host(ip="10.0.0.5", ttl=128, open_ports=[445]), gw),
                         "Windows computer")
        self.assertEqual(ni.guess_device(ni.Host(ip="10.0.0.6", ttl=64, open_ports=[22]), gw),
                         "Linux / Unix")


class TestBundledOui(unittest.TestCase):
    def test_bundled_list_loads(self):
        path = os.path.join(os.path.dirname(__file__), "..", "oui.csv")
        db = ni.load_oui(ni.Path(path))
        self.assertGreater(len(db), 30000)
        self.assertEqual(ni.lookup_vendor("B8:27:EB:00:00:01", db), "Raspberry Pi Foundation")


class TestInventory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.csv = os.path.join(self.tmp.name, "known.csv")
        with open(self.csv, "w", encoding="utf-8") as f:
            f.write("IP Address,MAC Address,Hostname,Location\n"
                    "10.0.0.10,00-1B-21-00-00-10,WS-01,Front desk\n"
                    "10.0.0.11,00:1B:21:00:00:11,WS-02,Service\n"
                    "10.0.0.12,,PRINTER-1,Parts\n"
                    "10.0.0.13,00:1B:21:00:00:13,WS-04,Office\n"
                    "10.9.9.9,,FAR-AWAY,Other site\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_matching(self):
        known = ni.load_known(self.csv)
        self.assertEqual(known[0]["mac"], "00:1B:21:00:00:10")
        hosts = [
            ni.Host(ip="10.0.0.10", mac="00:1B:21:00:00:10", alive=True),   # OK
            ni.Host(ip="10.0.0.50", mac="00:1B:21:00:00:11", alive=True),   # moved
            ni.Host(ip="10.0.0.12", mac="AA:BB:CC:00:00:01", alive=True),   # inv has no mac -> OK
            ni.Host(ip="10.0.0.77", mac="AA:BB:CC:00:00:77", alive=True),   # unknown
        ]
        scanned = {f"10.0.0.{i}" for i in range(1, 255)}
        missing = ni.apply_known(hosts, known, scanned)
        self.assertEqual(hosts[0].status, "OK")
        self.assertEqual(hosts[0].inventory["location"], "Front desk")
        self.assertTrue(hosts[1].status.startswith("IP MISMATCH"))
        self.assertEqual(hosts[2].status, "OK")
        self.assertEqual(hosts[3].status, "NOT IN INVENTORY")
        self.assertEqual([m.ip for m in missing], ["10.0.0.13"])   # 10.9.9.9 was not scanned

    def test_mac_mismatch(self):
        known = ni.load_known(self.csv)
        h = ni.Host(ip="10.0.0.13", mac="00:1B:21:99:99:99", alive=True)
        ni.apply_known([h], known, {"10.0.0.13"})
        self.assertTrue(h.status.startswith("MAC MISMATCH"))

    def test_compare(self):
        prev = os.path.join(self.tmp.name, "prev.json")
        with open(prev, "w") as f:
            json.dump({"hosts": [
                {"ip": "10.0.0.10", "mac": "00:1B:21:00:00:10", "hostname": "ws-01", "alive": True},
                {"ip": "10.0.0.11", "mac": "00:1B:21:00:00:11", "hostname": "ws-02", "alive": True},
                {"ip": "10.0.0.20", "mac": "00:1B:21:00:00:20", "hostname": "ws-20", "alive": True},
            ]}, f)
        hosts = [ni.Host(ip="10.0.0.10", mac="00:1B:21:00:00:10", hostname="WS-01.corp.local"),
                 ni.Host(ip="10.0.0.11", mac="00:1B:21:00:00:99"),
                 ni.Host(ip="10.0.0.30")]
        gone = ni.apply_compare(hosts, prev, {"10.0.0.10", "10.0.0.11", "10.0.0.20", "10.0.0.30"})
        self.assertEqual(hosts[0].change, "")
        self.assertTrue(hosts[1].change.startswith("MAC CHANGED"))
        self.assertEqual(hosts[2].change, "NEW")
        self.assertEqual(gone, ["10.0.0.20"])


if __name__ == "__main__":
    unittest.main()
