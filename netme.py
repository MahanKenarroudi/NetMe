#!/usr/bin/python3
"""NetMe — a small GTK connection monitor. GPL-3.0-or-later."""
from collections import deque
from statistics import median
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
import shutil
import sys
import os
from pathlib import Path
import json
import socket
import sqlite3
import subprocess
import threading
import time

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Soup", "3.0")
from gi.repository import Adw, Gio, GLib, Gtk, Soup

INTERVAL = 5
WEBSITE_INTERVAL = 15
PROXY_TEST_URL = "https://example.com/"
TARGETS = ("1.1.1.1", "8.8.8.8")
STATES = {
    "start": ("Checking…", "Testing your connection", "dim-label"),
    "ok": ("Online", "Internet and DNS checks passed", "success"),
    "paused": ("Paused", "Monitoring is paused", "dim-label"),
    "dns": ("DNS issue", "Internet reachable, but name lookup failed", "warning"),
    "vpn_path": ("VPN route check failed", "The tunnel or its network may be down", "warning"),
    "vpn_dns": ("DNS issue with VPN", "Name lookup failed while a tunnel was active", "warning"),
    "unstable": ("Unstable", "Connection quality has dropped", "warning"),
    "limited": ("Limited", "Only one internet target responded", "warning"),
    "local": ("No route", "Check your Wi-Fi or network cable", "error"),
    "router": ("Connection issue", "Router and internet checks failed", "error"),
    "outside": ("Internet unreachable", "Router responded, but internet checks failed", "error"),
    "unknown": ("Checks failed", "Neither internet target responded", "error"),
    "error": ("Check unavailable", "Could not run the network checks", "dim-label"),
}


def connect(host):
    start = time.monotonic()
    try:
        with socket.create_connection((host, 443), timeout=2):
            return round((time.monotonic() - start) * 1000)
    except OSError:
        return None


def lookup():
    # Bound resolver waits even if the system resolver is unresponsive.
    for name in ("example.com", "www.iana.org"):
        try:
            if subprocess.run(["getent", "ahosts", name], capture_output=True,
                              timeout=2).returncode == 0:
                return True
        except subprocess.TimeoutExpired:
            continue
    return False


def check_gateway():
    try:
        route = subprocess.run(["ip", "-4", "route", "get", TARGETS[0]],
                               capture_output=True, text=True, timeout=1)
        if route.returncode:
            return "local" if "unreachable" in route.stderr.lower() else "unknown"
        parts = route.stdout.split()
        if "via" not in parts:
            return "unknown"
        gateway = parts[parts.index("via") + 1]
        ping = subprocess.run(["ping", "-n", "-c", "1", "-W", "1", gateway],
                              capture_output=True, timeout=2)
        return {0: "outside", 1: "router"}.get(ping.returncode, "unknown")
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def probe():
    with ThreadPoolExecutor(max_workers=3) as pool:
        dns = pool.submit(lookup)
        times = [ms for ms in pool.map(connect, TARGETS) if ms is not None]
        if not times:
            return check_gateway(), None
        if not dns.result():
            return "dns", min(times)
        return ("ok" if len(times) == 2 else "limited"), min(times)


@dataclass(frozen=True)
class VPN:
    profiles: tuple = ()
    links: tuple = ()
    routes: tuple = ()
    incomplete: bool = False

    @property
    def detected(self):
        return bool(self.profiles or self.links)

    @property
    def routed(self):
        tunnels = {name for name, _ in self.links}
        return any(device in tunnels for device in self.routes)


def ip_json(*args):
    output = subprocess.run(["ip", "-j", *args], capture_output=True, check=True,
                            timeout=2, text=True).stdout
    return json.loads(output)


def vpn_state():
    """Only inspect local network metadata. Keep identifiers out of reports."""
    profiles, links, routes = [], [], []
    incomplete = False
    try:
        active = nm("-f", "TYPE,UUID,STATE,DEVICE,ACTIVE-PATH", "connection", "show", "--active")
        for line in active.splitlines():
            kind, uuid, state, device, session = line.split(":", 4)
            if kind in ("vpn", "wireguard", "tun", "ip-tunnel"):
                profiles.append((kind, uuid, state, device, session))
    except (OSError, ValueError, subprocess.SubprocessError):
        incomplete = True
    try:
        for link in ip_json("-d", "link", "show"):
            if "UP" not in link.get("flags", []):
                continue
            kind = link.get("linkinfo", {}).get("info_kind")
            name = link["ifname"]
            if kind in ("tun", "wireguard", "xfrm", "ovpn") or name.startswith(
                    ("tun", "tap", "tailscale", "proton", "nordlynx", "wg", "ppp")):
                links.append((name, link["ifindex"]))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        incomplete = True
    if links or profiles:
        for host in TARGETS:
            try:
                routes.append(ip_json("-4", "route", "get", host)[0]["dev"])
            except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
                routes.append(None)
    return VPN(tuple(sorted(profiles)), tuple(sorted(links)), tuple(routes), incomplete)


def classify(result, vpn):
    kind, ms = result
    if kind == "dns" and vpn.detected:
        return "vpn_dns", ms
    if kind in ("outside", "unknown", "router") and vpn.routed:
        return "vpn_path", ms
    return result


def vpn_advice(vpn, kind):
    if vpn.detected:
        if kind == "ok":
            return "A VPN or tunnel is active. Connectivity checks passed."
        if kind == "vpn_dns":
            return "DNS lookup failed while a tunnel was active. VPN DNS may be involved."
        if kind == "vpn_path":
            return "A check through the VPN tunnel failed. The tunnel or its underlying connection may be involved."
        return "A VPN or tunnel is active. The cause of the failed check is uncertain."
    if vpn.incomplete:
        return "NetMe could not fully check VPN status."
    return ""


def tunnel_fix(vpn):
    # Reconnect only one managed profile whose tunnel carried both failed checks.
    if vpn.incomplete or len(vpn.profiles) != 1 or len(vpn.links) != 1:
        return None
    kind, uuid, state, device, _ = vpn.profiles[0]
    tunnel = vpn.links[0][0]
    if kind not in ("vpn", "wireguard") or state != "activated":
        return None
    if device != tunnel or vpn.routes != (tunnel,) * len(TARGETS):
        return None
    return Fix("Reconnect VPN", ("nmcli", "-w", "12", "connection", "up", "uuid", uuid),
               "Retry the same VPN profile. This may interrupt the tunnel and expose traffic "
               "outside it during reconnection. Do you want NetMe to reconnect it?", vpn=vpn, reconnect_vpn=True)


@dataclass(frozen=True)
class Fix:
    title: str
    command: tuple
    description: str
    network: str = ""
    vpn: VPN = VPN()
    reconnect_vpn: bool = False


def nm(*args):
    result = subprocess.run(["nmcli", "-t", "--escape", "no", *args],
                            env={**os.environ, "LC_ALL": "C"}, timeout=3,
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


def local_fix():
    devices = nm("-f", "TYPE,STATE", "device", "status").splitlines()
    if any(line.startswith(("wifi:connected", "ethernet:connected", "tun:", "wireguard:"))
           for line in devices):
        return None
    if not any(line.startswith("wifi:") for line in devices):
        return None
    if nm("radio", "wifi") == "disabled":
        return Fix("Turn on Wi-Fi", ("nmcli", "radio", "wifi", "on"),
                   "Enable Wi-Fi and allow saved networks to reconnect.")
    if "wifi:disconnected" not in devices:
        return None
    profiles = []
    for line in nm("-f", "UUID,TYPE,TIMESTAMP,NAME", "connection", "show").splitlines():
        fields = line.split(":", 3)
        if len(fields) == 4:
            uuid, kind, used, name = fields
            if kind == "802-11-wireless" and used.isdigit() and int(used) > 0:
                profiles.append((int(used), uuid, name))
    if profiles:
        _, uuid, name = max(profiles)
        return Fix("Reconnect Wi-Fi", ("nmcli", "-w", "12", "connection", "up", "uuid", uuid),
                   "Reconnect the most recently used Wi-Fi profile.", name)
    return None


def proxy_status():
    # Test the configured listener only. Never send credentials or change routing.
    schema = Gio.SettingsSchemaSource.get_default()
    if not schema or not schema.lookup("org.gnome.system.proxy", True):
        return "Proxy settings unavailable."
    settings = Gio.Settings.new("org.gnome.system.proxy")
    mode = settings.get_string("mode")
    if mode != "manual":
        return "Automatic proxy configuration untested." if mode == "auto" else "No manual GNOME proxy."
    endpoints = set()
    for protocol in ("https", "http", "socks"):
        child = settings.get_child(protocol)
        host = child.get_string("host").strip().strip("[]")
        port = child.get_int("port")
        if host and port:
            endpoints.add((host, port))
    if not endpoints:
        return "Manual proxy has no HTTP, HTTPS or SOCKS endpoint."
    for host, port in endpoints:
        try:
            # Isolate hostname resolution so it cannot stall the repair flow.
            result = subprocess.run([sys.executable, "-I", "-c",
                "import socket,sys; socket.create_connection((sys.argv[1],int(sys.argv[2])),2).close()",
                host, str(port)], capture_output=True, timeout=3)
            if result.returncode:
                return "A proxy port is unreachable. Check your proxy client and GNOME settings."
        except (OSError, subprocess.TimeoutExpired):
            return "Proxy check timed out or was unavailable."
    return "Manual proxy ports responded. Forwarding is untested."


def diagnose():
    try:
        kind, ms = probe()
    except (OSError, subprocess.SubprocessError):
        return ("error", None), None, "Network checks unavailable."
    vpn = vpn_state()
    fix = None
    advice = {
        "ok": "Connectivity and name lookup passed.",
        "limited": "Retry later. A single test address may be blocked.",
        "local": "Check your network cable or select a Wi-Fi network.",
        "router": "Check the router and cable. Some routers ignore ping.",
        "outside": "Test another device on this network. If both fail, contact your provider.",
        "unknown": "Both test addresses failed. Check another device on this network.",
        "dns": "A stale DNS cache is one possible cause.",
    }[kind]
    kind, ms = classify((kind, ms), vpn)
    context = vpn_advice(vpn, kind)
    if vpn.detected:
        advice = context
        if kind == "vpn_path":
            fix = tunnel_fix(vpn)
        if kind not in ("ok", "vpn_dns") and not fix:
            advice += " Check the connection in your VPN app."
    elif context:
        advice += " " + context
    if kind in ("dns", "vpn_dns") and shutil.which("resolvectl"):
        fix = Fix("Clear DNS cache", ("resolvectl", "flush-caches"),
                  "Clear local cached DNS answers and retry name lookup.")
    if kind == "local" and not vpn.detected and not vpn.incomplete:
        try:
            fix = local_fix()
        except (OSError, subprocess.SubprocessError):
            advice += " NetworkManager unavailable."
    if fix:
        fix = replace(fix, vpn=vpn)
    return (kind, ms), fix, advice


def run_fix(expected, fix, *, approved=False):
    if approved is not True:
        return (expected, None), "Repair declined", "No command was run."
    current, available, _ = diagnose()
    if current[0] == "ok":
        return current, "Recovered before repair", "No command was run."
    if current[0] != expected or available != fix or vpn_state() != fix.vpn:
        return current, "Diagnosis changed", "Run Troubleshoot again. No command was run."
    try:
        result = subprocess.run(fix.command, timeout=16, capture_output=True,
                                stdin=subprocess.DEVNULL)
        command_ok = result.returncode == 0
        message = "Command completed." if command_ok else f"Command failed (exit {result.returncode})."
    except subprocess.TimeoutExpired:
        command_ok, message = False, "Command timed out."
    except OSError:
        command_ok, message = False, "Command unavailable or permission denied."
    # Require two successful post-checks before reporting a verified recovery.
    passes = 0
    for attempt in range(4):
        if attempt:
            time.sleep(2)
        try:
            current = probe()
        except (OSError, subprocess.SubprocessError):
            current = ("error", None)
        passes = passes + 1 if current[0] == "ok" else 0
        if passes == 2:
            after = vpn_state()
            if fix.reconnect_vpn:
                restored = tunnel_fix(after)
                if not restored or restored.command != fix.command:
                    return current, "VPN recovery unconfirmed", message + " The original VPN route could not be verified."
            elif after != fix.vpn:
                return current, "Network changed", message + " Connectivity returned, but VPN status changed."
            title = "Recovered after NetMe repair" if command_ok else "Connection recovered, repair unconfirmed"
            return current, title, message + " Two connectivity and DNS checks passed."
    return classify(current, vpn_state()), "Recovery unconfirmed", message + " Two consecutive checks did not pass."


def stamp(t):
    return datetime.fromtimestamp(t).strftime("%H:%M:%S")


OUTAGE_STATES = frozenset({"dns", "vpn_dns", "vpn_path", "local", "router", "outside", "unknown"})


def duration_label(seconds):
    minutes, seconds = divmod(round(seconds), 60)
    if minutes:
        return f"{minutes} min {seconds} sec"
    return f"{seconds} sec"


class ConnectionHealth:
    def __init__(self):
        self.reset()

    def reset(self):
        self.previous = None
        self.recent = deque(maxlen=6)
        self.baseline = deque(maxlen=60)
        self.slow = 0
        self.failed = None
        self.outage = None
        self.recovered_at = None

    def observe(self, now, kind, ms):
        if self.previous is not None and not 0 < now - self.previous < 2 * INTERVAL + 2:
            self.reset()
        self.previous = now
        self.recent.append(kind)

        event = None
        if kind in OUTAGE_STATES:
            self.recovered_at = None
            if self.outage is None:
                if self.failed is None:
                    self.failed = now
                else:
                    self.outage = self.failed
                    event = ("Connection interrupted", STATES[kind][1])
        else:
            self.failed = None
            if self.outage is not None:
                if kind != "ok":
                    self.recovered_at = None
                elif self.recovered_at is None:
                    self.recovered_at = now
                else:
                    duration = duration_label(self.recovered_at - self.outage)
                    event = ("Connection restored", f"Interruption lasted about {duration}.")
                    self.outage = None
                    self.recovered_at = None

        detail = None
        if kind != "ok":
            self.slow = 0
        if kind == "ok" and ms is not None:
            while self.baseline and now - self.baseline[0][0] > 600:
                self.baseline.popleft()
            usual = median(sample for _, sample in self.baseline) if len(self.baseline) >= 6 else None
            if usual is not None and ms >= max(usual * 2, usual + 60):
                self.slow += 1
            else:
                self.slow = 0
                self.baseline.append((now, ms))
            failures = sum(check in OUTAGE_STATES or check == "limited" for check in self.recent)
            if failures >= 2:
                detail = "Online now, but several recent checks failed"
            elif self.slow >= 3:
                detail = f"Response is slower than usual · typical {round(usual)} ms"
        return detail, event


def website_url(text):
    text = text.strip()
    if not text or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("Enter a website address such as https://example.com.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        if (parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None
                or "\\" in text or parts.port == 0):
            raise ValueError()
        host = parts.hostname
        if ":" in host:
            host = f"[{host}]"
        default_port = 443 if parts.scheme == "https" else 80
        if parts.port is not None and parts.port != default_port:
            host += f":{parts.port}"
        url = parts._replace(netloc=host, path=parts.path or "/", fragment="").geturl()
        message = Soup.Message.new("HEAD", url)
        if message is not None:
            return message.get_uri().to_string()
    except (ValueError, GLib.Error, UnicodeError):
        pass
    raise ValueError("Use an HTTP or HTTPS address without a username or password.")


def proxy_url(text):
    text = text.strip()
    if not text:
        return None
    try:
        parts = urlsplit(text)
        if (parts.scheme in ("http", "socks5") and parts.hostname and parts.port
                and parts.username is None and parts.path in ("", "/")
                and not (parts.query or parts.fragment)
                and not any(c.isspace() or c in "\\" or ord(c) < 32 for c in text)):
            host = parts.hostname
            host = f"[{host}]" if ":" in host else host
            return f"{parts.scheme}://{host}:{parts.port}"
    except ValueError:
        pass
    raise ValueError("Enter an HTTP or SOCKS5 proxy address with a port.")


class History:
    """Store confirmed incidents only. A gap in monitoring ends the observation."""
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS events "
                        "(start REAL, last REAL, kind TEXT, recovered INTEGER)")
        self.db.execute("CREATE TABLE IF NOT EXISTS checks (at REAL, title TEXT, details TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS websites (url TEXT PRIMARY KEY)")
        self.db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.reset()

    def log_check(self, title, details):
        with self.db:
            self.db.execute("INSERT INTO checks VALUES (?,?,?)", (time.time(), title, details))

    def reset(self):
        self.pending = self.active = self.previous = None
        self.samples = []

    def record(self, t, kind, display_kind=None):
        if self.previous is not None and not 0 < t - self.previous < 2 * INTERVAL:
            self.reset()
        self.previous = t
        self.samples = (self.samples + [(t, display_kind or kind)])[-60:]
        with self.db:
            self.db.execute("DELETE FROM checks WHERE at < ?", (t - 30 * 86400,))
            self.db.execute("DELETE FROM events WHERE last < ?", (t - 30 * 86400,))
            if kind == "error":
                self.active = self.pending = None
            elif kind == "ok":
                if self.active:
                    self.db.execute("UPDATE events SET last=?, recovered=1 WHERE rowid=?",
                                    (t, self.active))
                self.active = self.pending = None
            elif self.active:
                self.db.execute("UPDATE events SET last=?, kind=? WHERE rowid=?",
                                (t, kind, self.active))
            elif self.pending is None:
                self.pending = t
            else:
                self.active = self.db.execute("INSERT INTO events VALUES (?,?,?,0)",
                                              (self.pending, t, kind)).lastrowid

    def events(self):
        return self.db.execute("SELECT rowid, start, last, kind, recovered FROM events "
                               "ORDER BY start DESC").fetchall()

    def report(self):
        lines = ["NetMe  ·  Connection history", "Local time  ·  Last 30 days", ""]
        for row, start, last, kind, recovered in self.events():
            end = "ongoing" if row == self.active else "last observed"
            if recovered:
                end = "recovered"
            date = datetime.fromtimestamp(start).strftime("%Y-%m-%d %H:%M:%S")
            finish = datetime.fromtimestamp(last).strftime("%Y-%m-%d %H:%M:%S")
            lines.extend([f"{date}  →  {finish} ({end})", STATES[kind][1], ""])
        if len(lines) == 3:
            lines.append("No confirmed interruptions recorded.")
        checks = self.db.execute("SELECT at, title, details FROM checks WHERE at >= ? "
                                 "ORDER BY at DESC", (time.time() - 30 * 86400,))
        for at, title, details in checks:
            date = datetime.fromtimestamp(at).strftime("%Y-%m-%d %H:%M:%S")
            lines.extend(["", date + "  ·  " + title, details])
        return "\n".join(lines)


STYLE = b"""
.netme-badge {
    min-width: 60px;
    min-height: 60px;
    border-radius: 999px;
    background-color: alpha(currentColor, 0.10);
}
.netme-sample {
    min-height: 14px;
    border-radius: 3px;
    background-color: currentColor;
    opacity: 0.17;
}
.netme-sample.success, .netme-sample.warning, .netme-sample.error {
    opacity: 0.85;
}
"""

STATUS_STYLE = {
    "ok": ("object-select-symbolic", "success"),
    "start": ("content-loading-symbolic", "dim-label"),
    "paused": ("media-playback-pause-symbolic", "dim-label"),
    "error": ("dialog-information-symbolic", "dim-label"),
}


def label(text, style="", align=0):
    widget = Gtk.Label(label=text, xalign=align)
    if style:
        widget.add_css_class(style)
    return widget


def box(vertical=False, spacing=0):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical
                   else Gtk.Orientation.HORIZONTAL, spacing=spacing)


def margin(widget, size):
    widget.set_margin_top(size)
    widget.set_margin_bottom(size)
    widget.set_margin_start(size)
    widget.set_margin_end(size)


def status_style(kind):
    if kind in STATUS_STYLE:
        return STATUS_STYLE[kind]
    if STATES[kind][2] == "warning":
        return "dialog-warning-symbolic", "warning"
    return "network-offline-symbolic", "error"


class Monitor:
    def __init__(self, window, history):
        self.window, self.history = window, history
        self.kind, self.generation, self.busy = "start", 0, False
        self.due = 0
        self.timer = None
        self.repairing = False
        self.health = ConnectionHealth()
        self.websites = dict.fromkeys((url for url, in history.db.execute(
            "SELECT url FROM websites ORDER BY rowid LIMIT 3")), "Waiting for first check")
        self.website_jobs = {}
        self.website_rows = {}
        self.website_dialog = None
        row = history.db.execute("SELECT value FROM settings WHERE key='proxy'").fetchone()
        self.custom_proxy = row[0] if row else None
        self.website_session = self.new_website_session()
        self.websites_due = self.proxy_due = 0
        self.proxy_job = self.refresh_source = None
        self.network_watches = []
        window.set_title("NetMe")
        window.set_default_size(420, -1)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.add_css_class("flat")
        toolbar.add_top_bar(header)
        history_button = Gtk.Button(icon_name="document-open-recent-symbolic",
                                    tooltip_text="Connection history")
        history_button.update_property([Gtk.AccessibleProperty.LABEL], ["Connection history"])
        history_button.connect("clicked", self.show_history)
        header.pack_start(history_button)
        sites = Gtk.Button(icon_name="web-browser-symbolic", tooltip_text="Websites")
        sites.update_property([Gtk.AccessibleProperty.LABEL], ["Websites"])
        sites.connect("clicked", self.show_websites)
        header.pack_start(sites)

        self.pause = Gtk.Button(icon_name="media-playback-pause-symbolic",
                                tooltip_text="Pause monitoring")
        self.pause.update_property([Gtk.AccessibleProperty.LABEL], ["Pause monitoring"])
        self.pause.connect("clicked", self.toggle)
        header.pack_end(self.pause)

        body = box(True, 18)
        margin(body, 22)
        toolbar.set_content(body)
        window.set_content(toolbar)

        status = box(True, 6)
        self.badge = Gtk.Image(pixel_size=28, halign=Gtk.Align.CENTER)
        status.append(self.badge)
        self.title = label("", "title-1", .5)
        self.detail = label("", "dim-label", .5)
        self.detail.set_wrap(True)
        self.detail.set_justify(Gtk.Justification.CENTER)
        status.append(self.title)
        status.append(self.detail)
        body.append(status)

        card = box(True, 0)
        card.add_css_class("card")
        body.append(card)

        timeline = box(True, 8)
        margin(timeline, 14)
        chart = box(spacing=2)
        chart.set_homogeneous(True)
        chart.set_tooltip_text("Green means online. Amber means unstable or limited. "
                               "Red means unreachable. Gray means no data.")
        self.bars = [box() for _ in range(60)]
        for bar in self.bars:
            bar.add_css_class("netme-sample")
            chart.append(bar)
        timeline.append(chart)
        axis = box()
        ago = label("5 min ago", "caption")
        ago.set_hexpand(True)
        axis.append(ago)
        axis.append(label("Now", "caption"))
        timeline.append(axis)
        card.append(timeline)
        card.append(Gtk.Separator())

        metrics = box(spacing=12)
        margin(metrics, 14)
        self.latency = label("—", "title-3")
        self.count = label("0", "title-3", 1)
        self.proxy_value = label("Checking…", "title-3", .5)
        self.proxy_value.set_tooltip_text("HTTPS response through the selected proxy to example.com. "
                                         "None means Ubuntu selected a direct route for this address.")
        for title, value, align in [("Route TCP", self.latency, 0),
                                    ("Proxy HTTPS", self.proxy_value, .5),
                                    ("Interruptions today", self.count, 1)]:
            group = box(True, 3)
            group.set_hexpand(True)
            group.append(label(title, "dim-label", align))
            group.append(value)
            metrics.append(group)
        self.latency.set_tooltip_text("Raw TCP through the OS route. Bypasses application proxies and may use a system-wide VPN tunnel.")
        self.count.set_tooltip_text("Two consecutive unsuccessful or limited checks count as one incident.")
        card.append(metrics)

        self.last = label("", "caption", .5)
        body.append(self.last)
        self.trouble = Gtk.Button(label="Troubleshoot", halign=Gtk.Align.CENTER)
        self.trouble.add_css_class("pill")
        self.trouble.connect("clicked", self.troubleshoot)
        body.append(self.trouble)
        self.render("start", None)
        window.connect("close-request", self.stop)

    def update_bars(self):
        slots = [None] * 60
        for t, kind in self.history.samples:
            age = round((self.history.previous - t) / INTERVAL)
            if 0 <= age < 60:
                slots[59 - age] = kind
        for bar, kind in zip(self.bars, slots):
            classes = ["netme-sample"]
            if kind:
                classes.append(status_style(kind)[1])
            bar.set_css_classes(classes)

    def render(self, kind, ms, status_detail=None):
        self.kind = kind
        title, detail, _ = STATES[kind]
        self.title.set_text(title)
        self.detail.set_text(status_detail or detail)
        self.latency.set_text("—" if ms is None else f"{ms} ms")
        events = self.history.events()
        today = datetime.now().date()
        self.count.set_text(str(sum(datetime.fromtimestamp(row[1]).date() == today
                                    for row in events)))
        last = ""
        if self.history.active:
            last = "Interrupted since " + stamp(events[0][1])
        elif events and datetime.fromtimestamp(events[0][1]).date() == today:
            last = "Last interruption at " + stamp(events[0][1])
        self.last.set_text(last)
        self.last.set_visible(bool(last))
        icon, style = status_style(kind)
        self.badge.set_from_icon_name(icon)
        self.badge.set_css_classes(["netme-badge", style])
        self.update_bars()

    def troubleshoot(self, *_):
        self.generation += 1
        self.repairing = True
        self.trouble.set_sensitive(False)
        self.pause.set_sensitive(False)
        self.detail.set_text("Checking network, DNS, VPN and proxy…")
        threading.Thread(target=self.inspect_network, args=(self.generation,), daemon=True).start()

    def inspect_network(self, generation):
        current, fix, advice = diagnose()
        try:
            proxy = proxy_status()
        except (GLib.Error, OSError, ValueError):
            proxy = "Proxy settings unavailable."
        GLib.idle_add(self.present_diagnosis, generation, current, fix, advice, proxy)

    def message(self, title, text, callback, action=None):
        dialog = Adw.AlertDialog(heading=title, body=text)
        dialog.add_response("close", "Leave unchanged" if action else "Close")
        dialog.set_default_response("close")
        dialog.set_close_response("close")
        if action:
            dialog.add_response("repair", action)
        dialog.connect("response", lambda _dialog, response: callback(response == "repair"))
        dialog.present(self.window)

    def present_diagnosis(self, generation, current, fix, advice, proxy):
        if generation != self.generation:
            return False
        kind = current[0]
        self.render(*current)
        title = STATES[kind][0]
        if kind == "ok" and "unreachable" in proxy:
            title = "Possible proxy issue"
        if kind in ("vpn_path", "vpn_dns"):
            title = "Possible VPN-related issue"
        text = advice + "\n\n" + proxy
        self.history.log_check(title, text)
        if fix:
            text += "\n\n" + fix.description
            if fix.network:
                text += "\nNetwork: " + fix.network
            if not fix.reconnect_vpn:
                text += ("\n\nThis may affect VPN connections, including ones NetMe cannot detect. "
                         "Do you want NetMe to apply this fix once?")
        self.message(title, text,
                     lambda accepted: self.confirm(generation, kind, fix, accepted),
                     fix.title if fix else None)
        return False

    def confirm(self, generation, kind, fix, accepted):
        if generation != self.generation:
            return
        if accepted and fix:
            self.detail.set_text("Running repair and verifying connection…")
            threading.Thread(target=self.repair_worker, args=(generation, kind, fix),
                             daemon=True).start()
        else:
            if fix:
                self.history.log_check("Repair declined", "No command was run.")
            self.resume_checks()

    def repair_worker(self, generation, kind, fix):
        result, title, detail = run_fix(kind, fix, approved=True)
        GLib.idle_add(self.repaired, generation, kind, fix, result, title, detail)

    def repaired(self, generation, kind, fix, result, title, detail):
        if generation != self.generation:
            return False
        text = (f"Before: {STATES[kind][0]}\nRequested action: {fix.title}\n"
                f"{detail}\nLast check: {STATES[result[0]][0]}")
        self.history.log_check(title, text)
        # A long interactive repair may span the regular sampling gap.
        if self.history.active and result[0] == "ok" and title.startswith("Recovered after"):
            self.history.previous = None
        self.history.record(time.time(), result[0])
        self.render(*result)
        self.message(title, text, lambda _: self.resume_checks()
                     if generation == self.generation else None)
        return False

    def resume_checks(self):
        self.repairing = False
        self.trouble.set_sensitive(True)
        self.pause.set_sensitive(True)
        self.due = 0
        self.tick()

    def show_history(self, *_):
        dialog = Adw.Dialog(title="Connection history", content_width=510, content_height=360)
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar.add_top_bar(header)

        report = self.history.report()
        copy = Gtk.Button(label="Copy report")
        copy.connect("clicked", lambda button: self.copy_report(button, report))
        header.pack_start(copy)
        view = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR,
                            left_margin=20, right_margin=20, top_margin=18, bottom_margin=18)
        view.get_buffer().set_text(report)
        scroll = Gtk.ScrolledWindow(child=view)
        toolbar.set_content(scroll)
        dialog.set_child(toolbar)
        dialog.present(self.window)

    def copy_report(self, button, report):
        self.window.get_clipboard().set(report)
        button.set_label("Copied")

    def watch_network(self):
        monitor = Gio.NetworkMonitor.get_default()
        self.network_watches.append((monitor, monitor.connect("network-changed", self.network_changed)))
        schemas = Gio.SettingsSchemaSource.get_default()
        if schemas and schemas.lookup("org.gnome.system.proxy", True):
            root = Gio.Settings.new("org.gnome.system.proxy")
            for settings in (root, *(root.get_child(name) for name in ("http", "https", "socks"))):
                self.network_watches.append((settings, settings.connect("changed", self.network_changed)))

    def network_changed(self, *_):
        if self.kind == "paused":
            return
        if self.refresh_source:
            GLib.source_remove(self.refresh_source)
        self.refresh_source = GLib.timeout_add(200, self.refresh_network)

    def refresh_network(self):
        self.refresh_source = None
        if self.kind == "paused":
            return False
        if not self.repairing:
            self.generation += 1
            self.health.baseline.clear()
            self.health.slow = 0
            self.due = 0
        self.refresh_websites()
        return False

    def new_website_session(self):
        resolver = (Gio.SimpleProxyResolver.new(self.custom_proxy, None) if self.custom_proxy
                    else Gio.ProxyResolver.get_default())
        return Soup.Session(timeout=5, proxy_resolver=resolver)

    def refresh_websites(self, *_):
        if self.kind == "paused":
            return
        self.cancel_websites()
        self.cancel_proxy()
        self.website_session = self.new_website_session()
        for url in self.websites:
            self.site_status(url, "Checking…")
        self.proxy_value.set_text("Checking…")
        self.websites_due = 0
        self.proxy_due = 0
        self.tick()

    def cancel_proxy(self):
        if self.proxy_job:
            self.proxy_job.cancel()
            self.proxy_job = None

    def check_proxy(self):
        if self.proxy_job:
            return
        self.proxy_job = Gio.Cancellable()
        resolver = self.website_session.get_proxy_resolver()
        resolver.lookup_async(PROXY_TEST_URL, self.proxy_job, self.proxy_resolved, self.proxy_job)

    def proxy_resolved(self, resolver, result, job):
        if job is not self.proxy_job:
            return
        try:
            routes = resolver.lookup_finish(result)
        except GLib.Error:
            self.proxy_job = None
            self.proxy_value.set_text("Unavailable")
            return
        if not routes or routes[0] == "direct://":
            self.proxy_job = None
            self.proxy_value.set_text("None")
            return

        # Use the selected proxy explicitly, with a fresh connection and no direct fallback.
        request = Soup.Message.new("HEAD", PROXY_TEST_URL)
        request.set_flags(Soup.MessageFlags.NO_REDIRECT)
        proxy = Gio.SimpleProxyResolver.new(routes[0], None)
        session = Soup.Session(timeout=5, proxy_resolver=proxy)
        session.send_async(request, GLib.PRIORITY_DEFAULT, job, self.proxy_finished,
                           (job, time.monotonic()))

    def proxy_finished(self, session, result, data):
        job, started = data
        try:
            session.send_finish(result).close(None)
            value = f"{round((time.monotonic() - started) * 1000)} ms"
        except GLib.Error:
            value = "No response"
        if job is self.proxy_job:
            self.proxy_job = None
            self.proxy_value.set_text(value)

    def show_websites(self, *_):
        dialog = Adw.Dialog(title="Websites", content_width=440, content_height=350)
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar.add_top_bar(header)
        check = Gtk.Button(label="Check now", sensitive=self.kind != "paused")
        check.connect("clicked", self.refresh_websites)
        header.pack_start(check)
        group = Adw.PreferencesGroup(description="Checks every few seconds while this window is open.")
        margin(group, 18)
        content = box(True, 12)
        content.append(group)
        content.append(self.proxy_preferences())
        scroll = Gtk.ScrolledWindow(child=content, hscrollbar_policy=Gtk.PolicyType.NEVER)
        toolbar.set_content(scroll)
        dialog.set_child(toolbar)
        self.website_dialog = dialog
        self.website_group = group
        self.website_rows = {}
        self.website_entry = Adw.EntryRow(title="Website address")
        add = Gtk.Button(label="Add", valign=Gtk.Align.CENTER)
        self.website_entry.add_suffix(add)
        add.connect("clicked", self.add_website)
        self.website_entry.connect("entry-activated", self.add_website)
        self.website_error = label("", "error")
        self.website_error.set_wrap(True)
        self.website_error.set_visible(False)
        group.set_header_suffix(self.website_error)
        for url in self.websites:
            self.add_website_row(url)
        group.add(self.website_entry)
        self.website_entry.set_visible(len(self.websites) < 3)
        dialog.connect("closed", self.close_websites)
        dialog.present(self.window)
        self.refresh_websites()

    def proxy_preferences(self):
        group = Adw.PreferencesGroup()
        margin(group, 18)
        proxy = Adw.ExpanderRow(title="Proxy", subtitle="Custom address" if self.custom_proxy
                                else "Automatic · Ubuntu settings")
        proxy.set_title_lines(1)
        entry = Adw.EntryRow(title="HTTP or SOCKS5 address")
        entry.set_text(self.custom_proxy or "")
        apply = Gtk.Button(label="Apply", valign=Gtk.Align.CENTER)
        entry.add_suffix(apply)
        row = Adw.ActionRow(title="Leave empty to use Ubuntu settings.",
                            subtitle="Example: socks5://127.0.0.1:1080")
        def save(*_):
            try:
                value = proxy_url(entry.get_text())
            except ValueError as exc:
                row.set_title(str(exc))
                return
            with self.history.db:
                if value:
                    self.history.db.execute("INSERT OR REPLACE INTO settings VALUES ('proxy', ?)", (value,))
                else:
                    self.history.db.execute("DELETE FROM settings WHERE key='proxy'")
            self.custom_proxy = value
            proxy.set_subtitle("Custom address" if value else "Automatic · Ubuntu settings")
            row.set_title("Proxy saved.")
            if self.kind == "paused":
                self.website_session = self.new_website_session()
            else:
                self.refresh_websites()
        apply.connect("clicked", save)
        entry.connect("entry-activated", save)
        proxy.add_row(entry)
        proxy.add_row(row)
        group.add(proxy)
        return group

    def close_websites(self, dialog):
        if self.website_dialog == dialog:
            self.website_dialog = None
            self.website_rows = {}

    def add_website(self, *_):
        if len(self.websites) >= 3:
            return
        try:
            url = website_url(self.website_entry.get_text())
            if url in self.websites:
                raise ValueError("You already monitor this website.")
        except ValueError as exc:
            self.website_error.set_text(str(exc))
            self.website_error.set_visible(True)
            return
        with self.history.db:
            self.history.db.execute("INSERT INTO websites VALUES (?)", (url,))
        self.websites[url] = "Waiting for first check"
        self.website_group.remove(self.website_entry)
        self.add_website_row(url)
        self.website_group.add(self.website_entry)
        self.website_entry.set_text("")
        self.website_error.set_visible(False)
        self.website_entry.set_visible(len(self.websites) < 3)
        if self.kind != "paused":
            self.check_website(url)

    def add_website_row(self, url):
        row = Adw.ActionRow(title=url, subtitle=self.websites[url], title_lines=1,
                            use_markup=False, tooltip_text=url)
        remove = Gtk.Button(icon_name="edit-delete-symbolic", valign=Gtk.Align.CENTER,
                            tooltip_text="Remove website")
        remove.update_property([Gtk.AccessibleProperty.LABEL], ["Remove website"])
        remove.connect("clicked", lambda _: self.remove_website(url))
        row.add_suffix(remove)
        self.website_rows[url] = row
        self.website_group.add(row)

    def remove_website(self, url):
        with self.history.db:
            self.history.db.execute("DELETE FROM websites WHERE url=?", (url,))
        self.websites.pop(url)
        job = self.website_jobs.pop(url, None)
        if job:
            job.cancel()
        self.website_group.remove(self.website_rows.pop(url))
        self.website_error.set_visible(False)
        self.website_entry.set_visible(True)

    def site_status(self, url, status):
        self.websites[url] = status
        if url in self.website_rows:
            self.website_rows[url].set_subtitle(status)

    def check_website(self, url):
        if url in self.website_jobs:
            return
        request = Soup.Message.new("HEAD", url)
        request.set_flags(Soup.MessageFlags.NO_REDIRECT)
        cancellable = Gio.Cancellable()
        self.website_jobs[url] = cancellable
        self.website_session.send_async(request, GLib.PRIORITY_DEFAULT, cancellable,
                                        self.website_finished, (url, request, cancellable))

    def website_finished(self, session, result, job):
        url, request, cancellable = job
        try:
            session.send_finish(result).close(None)
            code = int(request.get_status())
            result_label = "Server error" if code >= 500 else "Responded"
            status = f"{result_label} · HTTP {code}"
        except GLib.Error as exc:
            if exc.matches(Gio.tls_error_quark(), Gio.TlsError.BAD_CERTIFICATE):
                status = "Certificate error"
            else:
                status = "No response"
        if self.website_jobs.get(url) is cancellable:
            self.website_jobs.pop(url)
            self.site_status(url, status)

    def cancel_websites(self):
        for job in self.website_jobs.values():
            job.cancel()
        self.website_jobs.clear()

    def notify(self, event):
        app = self.window.get_application()
        if event and app:
            notification = Gio.Notification.new(event[0])
            notification.set_body(event[1])
            app.send_notification("netme-connection", notification)

    def toggle(self, *_):
        self.generation += 1
        self.history.reset()
        resume = self.kind == "paused"
        self.health.reset()
        self.cancel_websites()
        self.cancel_proxy()
        self.proxy_value.set_text("Checking…" if resume else "Paused")
        self.websites_due = self.proxy_due = 0
        for url in self.websites:
            self.site_status(url, "Waiting for first check" if resume else "Paused")
        self.trouble.set_sensitive(resume)
        action = "Pause monitoring" if resume else "Resume monitoring"
        self.pause.set_icon_name("media-playback-pause-symbolic" if resume else
                                 "media-playback-start-symbolic")
        self.pause.set_tooltip_text(action)
        self.pause.update_property([Gtk.AccessibleProperty.LABEL], [action])
        self.render("start" if resume else "paused", None)
        self.due = 0
        self.tick()

    def start(self):
        self.watch_network()
        self.timer = GLib.timeout_add(500, self.tick)
        self.tick()

    def tick(self):
        if self.kind != "paused" and time.monotonic() >= self.websites_due:
            self.websites_due = time.monotonic() + (5 if self.website_dialog else WEBSITE_INTERVAL)
            for url in self.websites:
                self.check_website(url)
        if self.kind != "paused" and time.monotonic() >= self.proxy_due:
            self.proxy_due = time.monotonic() + 10
            self.check_proxy()
        if not self.repairing and not self.busy and self.kind != "paused" and time.monotonic() >= self.due:
            self.busy = True
            self.due = time.monotonic() + INTERVAL - 0.1
            threading.Thread(target=self.worker, args=(self.generation,), daemon=True).start()
        return True

    def worker(self, generation):
        try:
            result = probe()
            if result[0] in ("dns", "router", "unknown", "outside"):
                result = classify(result, vpn_state())
        except (OSError, subprocess.SubprocessError):
            result = ("error", None)
        GLib.idle_add(self.finish, generation, time.time(), result)

    def finish(self, generation, t, result):
        self.busy = False
        if generation == self.generation:
            kind, ms = result
            detail, event = self.health.observe(time.monotonic(), kind, ms)
            display_kind = "unstable" if detail else kind
            self.history.record(t, kind, display_kind)
            self.render(display_kind, ms, detail)
            self.notify(event)
        return False

    def stop(self, *_):
        self.generation += 1
        self.cancel_websites()
        self.cancel_proxy()
        if self.refresh_source:
            GLib.source_remove(self.refresh_source)
        for source, handler in self.network_watches:
            source.disconnect(handler)
        if self.timer:
            GLib.source_remove(self.timer)
        self.history.db.close()
        return False


def activate(app):
    if app.get_windows():
        app.get_windows()[0].present()
        return
    folder = Path(GLib.get_user_state_dir()) / "netme"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    provider = Gtk.CssProvider()
    provider.load_from_data(STYLE)
    window = Adw.ApplicationWindow(application=app)
    Gtk.StyleContext.add_provider_for_display(window.get_display(), provider,
                                             Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    monitor = Monitor(window, History(folder / "history.sqlite"))
    window.present()
    monitor.start()


if __name__ == "__main__":
    app = Adw.Application(application_id="io.github.MahanKenarroudi.NetMe")
    app.connect("activate", activate)
    app.run()
