<img src="netme-logo.png" alt="NetMe logo" width="100" height="100">

# NetMe

NetMe is a lightweight internet monitor for Ubuntu. When a call freezes or a page stops loading, open NetMe to see when the connection dropped, which checks failed, and whether it recovered.

[Download NetMe for Ubuntu](https://github.com/MahanKenarroudi/NetMe/releases/latest) · [Run from source](#run-from-source) · [License](LICENSE)

| Ubuntu dark theme | Ubuntu light theme |
|:---:|:---:|
| ![NetMe 0.4.0 in Ubuntu’s dark theme](NetMe-dark.png) | ![NetMe 0.4.0 in Ubuntu’s light theme](NetMe-light.png) |

*NetMe 0.4.0 interface previews using simulated network events.*

## Get started

Download the `.deb` file from [Releases](https://github.com/MahanKenarroudi/NetMe/releases), open it in Ubuntu App Center, and choose **Install**. Launch **NetMe** from Applications. Leave the window open or minimized to keep monitoring. Closing it stops the checks.

- **Read the timeline.** The timeline shows five minutes of recent checks. Green means the checks passed, amber flags an unstable connection or a partial failure, red means connectivity checks failed, and gray marks gaps.
- **Review interruptions.** Two consecutive problem checks count as one incident. Open **History** to see the last 30 days or copy a report for support.
- **Troubleshoot.** NetMe checks connectivity, DNS, VPN routes and configured GNOME proxy ports. It explains what it found and asks before running a repair.

## Website and proxy checks

Open **Websites** in the header to monitor up to three HTTP or HTTPS addresses. NetMe checks each address every 15 seconds, or every five seconds while the panel is open. **Check now** refreshes immediately. Ubuntu network and proxy changes also trigger a refresh.

**Route TCP** measures the fastest TCP connection through Ubuntu’s routing, including system-wide tunnels when they carry the test traffic. **Proxy HTTPS** measures a fresh HTTPS request through the selected proxy. The numbers can differ because they measure different routes and operations.

NetMe uses Ubuntu’s system proxy by default. In **Websites → Proxy**, enter an HTTP or SOCKS5 address with a port if your client exposes a separate proxy. Clear the address to return to automatic mode. When a custom proxy is selected, website checks use it and report failures through that route. Browser-only VPNs require a proxy endpoint that NetMe can use.

NetMe marks the connection **Unstable** when checks frequently fail or response times stay well above its recent baseline. Desktop notifications report sustained outages and confirmed recoveries with approximate downtime.

## Repairs and VPNs

An active VPN is a normal connection. When checks fail through a tunnel, NetMe reports what it observed. The underlying network can also cause the failure.

Depending on the diagnosis, NetMe can clear the local DNS cache, enable Wi-Fi, reconnect a saved wireless network, or retry a supported VPN profile. **Leave unchanged** is the default. Each repair requires a fresh confirmation. NetMe rechecks the diagnosis before acting and looks for two successful checks afterward.

VPN reconnection requires one active NetworkManager VPN or WireGuard profile with one matching tunnel carrying both failed test routes. Reconnecting can briefly expose traffic outside the tunnel. NetMe checks that the original profile carries both test routes again before reporting recovery. Browser-only proxies and some VPN clients may be invisible to these checks.

## How monitoring works

Every five seconds, NetMe tries TCP connections to `1.1.1.1` and `8.8.8.8` on port 443 and asks the system resolver for `example.com`, falling back to `www.iana.org`. Route TCP shows the faster successful TCP connection. If both addresses fail, NetMe checks the local IPv4 gateway. Blocked probes, cached DNS, captive portals and IPv6-only networks can affect the result.

NetMe stores reports in `~/.local/state/netme/history.sqlite` by default. It excludes VPN profile names, proxy addresses and credentials from reports. There is no account or analytics service.

## Run from source

Tested on Ubuntu 24.04 with Python 3, GTK 4 and libadwaita. From the repository directory, run the following commands.

```bash
sudo apt install python3 python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 gir1.2-soup-3.0 iproute2 iputils-ping
/usr/bin/python3 netme.py
```

Wi-Fi and VPN actions use NetworkManager. DNS cache clearing uses systemd-resolved. Run NetMe as your regular desktop user.

## License

[GNU General Public License v3.0 or later](LICENSE)
