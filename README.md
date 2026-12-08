<img src="netme-logo.png" alt="NetMe logo" width="100" height="100">

# NetMe

NetMe is a lightweight internet monitor for Ubuntu. When a call freezes or a page stops loading, open NetMe to see when the connection dropped, which checks failed, and whether it recovered.

[Download NetMe for Ubuntu](https://github.com/MahanKenarroudi/NetMe/releases/latest) · [Run from source](#run-from-source) · [License](LICENSE)

| Online after a brief outage | DNS lookup failure with an active VPN |
|:---:|:---:|
| ![NetMe showing a recovered connection and one interruption](online.png) | ![NetMe showing a name lookup failure while a VPN is active](vpn-dns.png) |

*Screenshots from NetMe 0.3.0 using simulated network events.*

## Get started

Download the `.deb` file from [Releases](https://github.com/MahanKenarroudi/NetMe/releases), open it in Ubuntu App Center, and choose **Install**. Launch **NetMe** from Applications. Leave the window open or minimized to keep monitoring. Closing it stops the checks.

- **Read the timeline.** Each bar represents a check in the last ten minutes. Green means the checks passed, amber flags a partial or uncertain result, red means both internet targets failed, and gray marks gaps.
- **Review interruptions.** Two consecutive problem checks count as one incident. Open **History** to see the last 30 days or copy a report for support.
- **Troubleshoot.** NetMe checks connectivity, DNS, VPN routes and configured GNOME proxy ports. It explains what it found and asks before running a repair.

## Repairs and VPNs

An active VPN is a normal connection. When checks fail through a tunnel, NetMe reports what it observed. The underlying network can also cause the failure.

Depending on the diagnosis, NetMe can clear the local DNS cache, enable Wi-Fi, reconnect a saved wireless network, or retry a supported VPN profile. **Leave unchanged** is the default. Each repair requires a fresh confirmation. NetMe rechecks the diagnosis before acting and looks for two successful checks afterward.

VPN reconnection requires one active NetworkManager VPN or WireGuard profile with one matching tunnel carrying both failed test routes. Reconnecting can briefly expose traffic outside the tunnel. NetMe checks that the original profile carries both test routes again before reporting recovery. Browser-only proxies and some VPN clients may be invisible to these checks.

## How monitoring works

Every ten seconds, NetMe tries TCP connections to `1.1.1.1` and `8.8.8.8` on port 443 and asks the system resolver for `example.com`, falling back to `www.iana.org`. Response time is the faster successful TCP connection. If both addresses fail, NetMe checks the local IPv4 gateway. Blocked probes, cached DNS, captive portals and IPv6-only networks can affect the result.

NetMe stores reports in `~/.local/state/netme/history.sqlite` by default. It excludes VPN profile names, proxy addresses and credentials from reports. There is no account or analytics service.

## Run from source

Tested on Ubuntu 24.04 with Python 3 and GTK 3. From the repository directory, run the following commands.

```bash
sudo apt install python3 python3-gi python3-cairo gir1.2-gtk-3.0 iproute2 iputils-ping
/usr/bin/python3 netme.py
```

Wi-Fi and VPN actions use NetworkManager. DNS cache clearing uses systemd-resolved. Run NetMe as your regular desktop user.

## License

[GNU General Public License v3.0 or later](LICENSE)
