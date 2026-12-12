# netCensus

**A simple, no-install network inventory scanner that helps with CIS Control 1 (Inventory and Control of Enterprise Assets).** Point it at a subnet and it builds a list of every device it finds: IP address, hostname, MAC address, NIC vendor, open ports, and a best guess at the OS and device type. It saves the list as **CSV** (opens in Excel), **JSON**, and a **self-contained HTML report** you can sort and filter.

It's built for small and mid-sized networks where nobody has an up-to-date inventory: offices, shops, clinics, schools, labs, home labs. It's especially useful where IPs are assigned **statically**, because it can:

- check a scan against your **existing inventory** and flag unknown devices, IP/MAC mismatches and missing machines
- list the **addresses that did not respond**, to help you pick the next static IP
- **compare against a previous scan** to show what's new, what changed and what's gone

```
IP            HOSTNAME          MAC                VENDOR                DEVICE (GUESS)     OPEN PORTS
------------  ----------------  -----------------  --------------------  -----------------  ------------------------
192.168.1.1   gateway.lan       A0:B1:C2:D3:E4:F5  Ubiquiti Inc          Router / gateway   53/dns, 80/http, 443/https
192.168.1.20  WS-FRONT-01       3C:52:82:11:22:33  HP Inc.               Windows computer   135/msrpc, 445/smb, 3389/rdp
192.168.1.31  NPI8A2C1F         00:1B:A9:4C:2C:1F  Brother Industries    Printer            80/http, 9100/jetdirect
192.168.1.40  nas01             00:11:32:AA:BB:CC  Synology Incorporated NAS / storage      80/http, 443/https, 445/smb
```

## Features

- **No dependencies.** One Python file, standard library only. Copy it to a USB stick and run it.
- **Cross-platform.** Windows, Linux and macOS.
- **No admin/root needed.** Uses the system `ping`, ordinary TCP connections, the OS ARP cache and NetBIOS queries.
- **Finds firewalled machines.** Windows blocks ping by default, so it also tries common TCP ports and reads the ARP cache. A machine that answers ARP on the local segment shows up even if it drops everything else.
- **Several hostname sources:** reverse DNS plus NetBIOS (which gives the Windows computer name, workgroup/domain and often the logged-on user, even with no DNS server).
- **MAC vendor lookup** from the official IEEE registry. A copy is bundled, so it works offline with no setup.
- **Device type hints** from open ports, TTL, vendor and web page titles (e.g. "Printer", "Camera / NVR", "Windows computer", "Router / gateway").
- **Fast.** A /24 usually takes 10–30 seconds.

## Requirements

- Python **3.9 or newer** ([python.org](https://www.python.org/downloads/). On Windows, tick "Add Python to PATH" when installing.)

## Quick start

```bash
git clone https://github.com/HutchSec/netCensus.git
cd netCensus

# Scan the network this computer is on
python netcensus.py
```

On Linux/macOS you can use `python3` and/or `chmod +x netcensus.py && ./netcensus.py`.

When it finishes it prints a table and writes three files to the current folder:

```
netcensus_20261212_091500.csv    <- open in Excel / Google Sheets
netcensus_20261212_091500.json   <- for scripts, and for --compare next time
netcensus_20261212_091500.html   <- open in any browser: sort, filter, share
```

## Usage

```bash
# A specific subnet
python netcensus.py 192.168.10.0/24

# Ranges and multiple targets
python netcensus.py 10.0.0.1-120 10.0.0.200-10.0.0.254 10.0.5.0/28

# Targets from a file (one per line, # comments allowed)
python netcensus.py @subnets.txt

# Check against your existing inventory
python netcensus.py 192.168.1.0/24 --known inventory.csv

# What changed since last time?
python netcensus.py 192.168.1.0/24 --compare netcensus_20261101_080000.json

# Name the output files yourself, CSV only
python netcensus.py -o reports/office -f csv

# Extra ports on top of the defaults; or a slower, more patient scan
python netcensus.py -p +5000,8000-8010
python netcensus.py -t 2 -w 32
```

### All options

| Option | Description |
|---|---|
| `targets` | CIDR, single IP, range (`a.b.c.d-e` or `a.b.c.d-w.x.y.z`) or `@file`. Default: this computer's subnet (capped at a /24 if the subnet is bigger). |
| `-p, --ports` | TCP ports to probe. `22,80,443`, `8000-8010`, `+5000` (defaults plus 5000) or `none`. |
| `-t, --timeout` | Seconds to wait for each probe (default 1.0). Raise it on slow or Wi-Fi networks. |
| `-w, --workers` | Hosts probed in parallel (default 64). |
| `--no-ping` / `--no-dns` / `--no-netbios` / `--no-http` | Turn off individual probes. |
| `--max-hosts` | Safety limit on how many addresses one run will scan (default 4096). |
| `-k, --known CSV` | Your existing inventory to check against (see below). |
| `-c, --compare JSON` | A previous JSON report to compare with. |
| `--no-free` | Don't list unused addresses. |
| `--update-oui` | Download the latest IEEE MAC vendor list to `~/.netcensus/oui.csv` (optional; a bundled copy is included). |
| `--oui-file CSV` | Use a specific vendor list file. |
| `-o, --output NAME` | Output path without extension. |
| `-f, --format` | Any of `csv,json,html` or `none` (default: all three). |
| `-q, --quiet` | No progress or table, just the file names. |

## Checking against your existing inventory

Put your current inventory in a CSV file with a header row. Only one of `ip`, `mac` or `hostname` is required. Common spellings like "IP Address", "MAC Address" and "Computer Name" work too. Any other columns (location, user, asset tag, notes...) are copied into the report as `Inventory: <column>`.

```csv
ip,mac,hostname,location,assigned_to,asset_tag
192.168.1.10,3C-52-82-11-22-33,WS-FRONT-01,Front desk,Reception,A-1001
192.168.1.11,,WS-SERVICE-02,Service bay,J. Smith,A-1002
192.168.1.31,00:1B:A9:4C:2C:1F,PRINTER-PARTS,Parts counter,,P-0003
```

See [`examples/inventory_example.csv`](examples/inventory_example.csv). A hand-written list typed into a spreadsheet and saved as CSV is enough.

Each device then gets an **Inventory Status**:

| Status | Meaning |
|---|---|
| `OK` | Matches your inventory. |
| `NOT IN INVENTORY` | A device you don't have on file. Find out what it is. |
| `IP MISMATCH` | A known MAC (device) is using a different IP than recorded. |
| `MAC MISMATCH` | A different device is on a recorded IP: hardware was swapped, or there's an **IP conflict**. |
| `NOT FOUND` | In your inventory but didn't respond: powered off, moved, or firewalled. |

Devices are matched by MAC address first, then by IP. Addresses in your inventory also count as taken when the tool lists unused addresses.

## CIS Controls alignment

netCensus is designed to help organizations meet **CIS Critical Security Controls v8.1, Control 1: Inventory and Control of Enterprise Assets**, which is the foundation of the CIS Controls. It's especially useful for small teams working toward Implementation Group 1 (IG1) and IG2.

| CIS Safeguard | How netCensus helps |
|---|---|
| **1.1** Establish and Maintain Detailed Enterprise Asset Inventory (IG1) | Builds an inventory of every responding device with IP, MAC, hostname, vendor, device type and more. You can carry your own fields (owner, location, asset tag) through with `--known`. Exports to CSV/JSON for your records. |
| **1.2** Address Unauthorized Assets (IG1) | Flags devices that are `NOT IN INVENTORY`, plus `IP MISMATCH` and `MAC MISMATCH`, so you can review them and then remove, deny or record them. `--compare` highlights new devices since the last scan. |
| **1.3** Utilize an Active Discovery Tool (IG2) | It *is* an active discovery tool: ICMP, TCP, ARP and NetBIOS probing. Schedule it to run regularly (see below). |
| **1.4** Use DHCP Logging to Update Enterprise Asset Inventory (IG2) | On networks with **static IPs** there are no DHCP logs to use. Regular netCensus scans checked against your inventory fill that gap. |
| **4.8** Uninstall or Disable Unnecessary Services (IG2) | The open-ports column gives a quick view of exposed services (Telnet, RDP, VNC, SMB...) worth reviewing. It's a starting point, not a full service audit. |

### Running it on a schedule

The CIS Safeguards expect discovery and inventory review to happen regularly. A simple way is a scheduled scan that compares against your inventory and keeps dated reports:

Output files are automatically named with the date and time, so each run keeps its own report.

**Windows (Task Scheduler):** create a daily task with *Program* `python`, *Arguments* `C:\tools\netCensus\netcensus.py 192.168.1.0/24 -k C:\tools\inventory.csv -q` and *Start in* `C:\reports`.

**Linux/macOS (cron)**, daily at 7:00:
```
0 7 * * * cd /var/reports/netcensus && python3 /opt/netCensus/netcensus.py 192.168.1.0/24 -k /opt/inventory.csv -q
```

Review flagged rows in the HTML report and update your inventory CSV as devices are approved or retired.

> netCensus supports these Safeguards. It doesn't make an organization compliant by itself. Control 1 also covers assets that are offline, remote or in the cloud, which a network scan can't see.

## How it works

1. **Discovery.** For every address: one ICMP ping (using the OS `ping` command), then non-blocking TCP connects to a handful of common ports. Both an open port and a *refused* connection prove a host is up.
2. **ARP cache.** Probing an address on the local segment makes the OS ARP for it, so afterwards the ARP cache holds the MAC of every local device that answered, **including ones whose firewall drops ping and TCP**. These show up with `Found By = arp`.
3. **Identification** (live hosts only): reverse DNS, a NetBIOS node-status query (UDP 137: computer name, workgroup, user, MAC) and the title of any web interface.
4. **Analysis.** Vendor from the MAC prefix, OS hint from the ping TTL (≈64 Linux/macOS, ≈128 Windows, ≈255 network gear), and a device-type guess from all of the above.

### Default ports

`22 ssh, 23 telnet, 53 dns, 80 http, 135 msrpc, 139 netbios, 443 https, 445 smb, 515 lpd, 554 rtsp, 631 ipp, 3389 rdp, 5900 vnc, 8080 http-alt, 8443 https-alt, 9100 jetdirect`

These were picked to find hosts and tell device types apart, not for security auditing. For that, use a dedicated tool such as [Nmap](https://nmap.org).

## Limitations and tips

- **MAC addresses only come from your own network segment.** ARP doesn't cross routers. For a remote subnet, MACs (and vendors) appear only for Windows machines that answer NetBIOS. For complete results, run the scan from a computer on each subnet/VLAN.
- **Devices that are off can't be found.** Scan during business hours, and keep in mind that "no response" doesn't guarantee an address is free.
- **Guesses are guesses.** OS and device type come from heuristics. Check anything important.
- **Phones and laptops often use randomized ("private") MACs** on Wi-Fi. These are marked in the Notes column and won't have a vendor.
- **IPv4 only.**
- **Vendor list age.** The bundled `oui.csv` is a snapshot of the IEEE registry from May 2024 (taken from the BSD-licensed [netaddr](https://github.com/netaddr/netaddr) package). Devices from manufacturers registered after that show a blank vendor. Run `--update-oui` for the latest list. It's saved to `~/.netcensus/oui.csv` and used in place of the bundled copy. If the download fails with `CERTIFICATE_VERIFY_FAILED` (a network that inspects HTTPS), netCensus retries with the system downloader. You can also save [oui.csv](https://standards-oui.ieee.org/oui/oui.csv) from your browser over the bundled file.
- On Wi-Fi or busy networks, try `-t 2` for more reliable results.
- On macOS the tool raises its open-file limit automatically. If you still see errors, lower `-w`.

## Running the tests

```bash
python -m unittest discover -s tests -v
```

The tests use sample output from Windows, Linux and macOS commands and don't touch the network.

## Responsible use

Only scan networks that you own or are authorized to manage. The tool is low-impact: one ping and a few TCP connection attempts per address, with no exploits and no password guessing. Even so, network scans can trigger intrusion-detection alerts, so let your security team know first if you have one.

## Contributing

Issues and pull requests are welcome. Helpful additions include sample command output from other OS versions or languages (for the parser tests), more device-type hints, and bug reports with the output of `python netcensus.py --version`.

## License

[MIT](LICENSE)
