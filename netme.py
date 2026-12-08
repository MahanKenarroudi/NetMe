#!/usr/bin/python3
"""NetMe — a small GTK connection monitor. GPL-3.0-or-later."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
import shutil
import sys
import os
from pathlib import Path
import io
import json
import cairo
import math
import socket
import sqlite3
import subprocess
import threading
import time

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GdkPixbuf, Gio, GLib, Gtk

INTERVAL = 10
TARGETS = ("1.1.1.1", "8.8.8.8")
GREEN, AMBER, RED, GRAY = "#008562", "#b5630b", "#c23c39", "#657483"
STATES = {
    "start": ("Checking…", "Testing your connection", GRAY),
    "ok": ("Online", "Internet and DNS checks passed", GREEN),
    "paused": ("Paused", "Monitoring is paused", GRAY),
    "dns": ("DNS issue", "Internet reachable, but name lookup failed", AMBER),
    "vpn_path": ("VPN route check failed", "The tunnel or its network may be down", AMBER),
    "vpn_dns": ("DNS issue with VPN", "Name lookup failed while a tunnel was active", AMBER),
    "limited": ("Limited", "Only one internet target responded", AMBER),
    "local": ("No route", "Check your Wi-Fi or network cable", RED),
    "router": ("Connection issue", "Router and internet checks failed", RED),
    "outside": ("Internet unreachable", "Router responded, but internet checks failed", RED),
    "unknown": ("Checks failed", "Neither internet target responded", RED),
    "error": ("Check unavailable", "Could not run the network checks", GRAY),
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


class History:
    """Store confirmed incidents only. A gap in monitoring ends the observation."""
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS events "
                        "(start REAL, last REAL, kind TEXT, recovered INTEGER)")
        self.db.execute("CREATE TABLE IF NOT EXISTS checks (at REAL, title TEXT, details TEXT)")
        self.reset()

    def log_check(self, title, details):
        with self.db:
            self.db.execute("INSERT INTO checks VALUES (?,?,?)", (time.time(), title, details))

    def reset(self):
        self.pending = self.active = self.previous = None
        self.samples = []

    def record(self, t, kind):
        if self.previous is not None and not 0 < t - self.previous < 2 * INTERVAL:
            self.reset()
        self.previous = t
        self.samples = (self.samples + [(t, kind)])[-60:]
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
#netme, #netme box {background-color:#f8fafb; color:#192d39;}
#netme label {color:#192d39; font: 10.5pt Sans;}
#netme .brand {font-size:14pt; font-weight:700;}
#netme .headline {font-size:23pt; font-weight:700;}
#netme .sub {color:#566a77; font-size:10pt;}
#netme .metric {font-size:15pt; font-weight:600;}
#netme button {background:#ffffff; border:1px solid #dce4e7; border-radius:9px;
               box-shadow:none; padding:5px 12px; min-height:20px; text-shadow:none;}
#netme button:hover {background:#e8f1f0;}
#netme button label {font-size:10pt; font-weight:600;}
#netme separator {background:#dce4e7; min-height:1px;}
"""


def label(text, style="", align=0):
    widget = Gtk.Label(label=text, xalign=align)
    if style:
        widget.get_style_context().add_class(style)
    return widget


def box(vertical=False, spacing=0):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical
                   else Gtk.Orientation.HORIZONTAL, spacing=spacing)


def color(ctx, value, alpha=1):
    rgba = Gdk.RGBA()
    rgba.parse(value)
    ctx.set_source_rgba(rgba.red, rgba.green, rgba.blue, alpha)


class Monitor:
    def __init__(self, window, history):
        self.window, self.history = window, history
        self.kind, self.generation, self.busy = "start", 0, False
        self.due = 0
        self.timer = None
        self.repairing = False
        window.set_name("netme")
        window.set_title("NetMe")
        window.set_icon_name("network-transmit-receive")
        window.set_resizable(False)
        provider = Gtk.CssProvider()
        provider.load_from_data(STYLE)
        Gtk.StyleContext.add_provider_for_screen(window.get_screen(), provider, 600)
        body = box(True, 18)
        body.set_border_width(24)
        body.set_size_request(404, -1)
        window.add(body)

        top = box()
        top.pack_start(label("NetMe", "brand"), True, True, 0)
        self.pause = Gtk.Button(label="Pause")
        self.pause.connect("clicked", self.toggle)
        self.trouble = Gtk.Button(label="Troubleshoot")
        self.trouble.connect("clicked", self.troubleshoot)
        top.set_spacing(8)
        top.add(self.trouble)
        top.add(self.pause)
        body.add(top)

        status = box(True, 5)
        self.badge = Gtk.Image()
        self.badge.set_size_request(-1, 68)
        status.add(self.badge)
        self.title = label("", "headline", .5)
        self.detail = label("", "sub", .5)
        status.add(self.title)
        status.add(self.detail)
        body.add(status)

        timeline = box(True, 6)
        self.bars = Gtk.Image()
        self.bars.set_size_request(-1, 28)
        self.bars.set_tooltip_text("Each bar is one check. Green: online. Amber: limited. "
                                   "Red: unreachable. Gray: no data.")
        timeline.add(self.bars)
        axis = box()
        axis.pack_start(label("10 min ago", "sub"), True, True, 0)
        axis.add(label("Now", "sub"))
        timeline.add(axis)
        body.add(timeline)
        body.add(Gtk.Separator())

        metrics = box()
        self.latency = label("—", "metric")
        self.count = label("0", "metric", 1)
        for title, value, align in [("Response time", self.latency, 0),
                                    ("Interruptions today", self.count, 1)]:
            group = box(True, 3)
            group.add(label(title, "sub", align))
            group.add(value)
            metrics.pack_start(group, True, True, 0)
        self.latency.set_tooltip_text("Fastest TCP connection to either test address")
        self.count.set_tooltip_text("Two consecutive unsuccessful or limited checks count as one incident.")
        body.add(metrics)
        bottom = box()
        self.last = label("", "sub")
        bottom.pack_start(self.last, True, True, 0)
        history_button = Gtk.Button(label="History")
        history_button.connect("clicked", self.show_history)
        bottom.add(history_button)
        body.add(bottom)
        self.render("start", None)
        window.connect("destroy", self.stop)

    @staticmethod
    def paint(image, width, height, draw):
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, width, height)
        draw(cairo.Context(surface), width)
        data = io.BytesIO()
        surface.write_to_png(data)
        loader = GdkPixbuf.PixbufLoader.new_with_type("png")
        loader.write(data.getvalue())
        loader.close()
        image.set_from_pixbuf(loader.get_pixbuf())

    def draw_badge(self, ctx, width):
        shade = STATES[self.kind][2]
        ctx.translate(width / 2, 34)
        for radius, alpha in [(33, .10), (24, 1)]:
            color(ctx, shade, alpha)
            ctx.arc(0, 0, radius, 0, math.tau)
            ctx.fill()
        ctx.set_source_rgb(1, 1, 1)
        ctx.set_line_width(3.5)
        ctx.set_line_cap(1)
        if self.kind == "ok":
            ctx.move_to(-10, 0)
            ctx.line_to(-3, 7)
            ctx.line_to(11, -7)
        elif self.kind == "paused":
            for x in (-5, 5):
                ctx.move_to(x, -8)
                ctx.line_to(x, 8)
        elif self.kind == "start":
            ctx.arc(0, 0, 10, 0, math.pi * 1.5)
        else:
            ctx.move_to(0, -10)
            ctx.line_to(0, 3)
            ctx.move_to(0, 10)
            ctx.line_to(0, 10.1)
        ctx.stroke()

    def draw_bars(self, ctx, width):
        width = width / 60
        ctx.set_line_width(width * .64)
        ctx.set_line_cap(1)
        slots = [None] * 60
        for t, sample in self.history.samples:
            age = round((self.history.previous - t) / INTERVAL)
            if 0 <= age < 60:
                slots[59 - age] = sample
        for i, kind in enumerate(slots):
            color(ctx, STATES[kind][2] if kind else "#dce4e7")
            x = (i + .5) * width
            ctx.move_to(x, 3)
            ctx.line_to(x, 25)
            ctx.stroke()

    def render(self, kind, ms):
        self.kind = kind
        title, detail, _ = STATES[kind]
        self.title.set_text(title)
        self.detail.set_text(detail)
        self.latency.set_text("—" if ms is None else f"{ms} ms")
        events = self.history.events()
        today = datetime.now().date()
        self.count.set_text(str(sum(datetime.fromtimestamp(row[1]).date() == today
                                    for row in events)))
        if self.history.active:
            self.last.set_text("Interrupted since " + stamp(events[0][1]))
        elif events and datetime.fromtimestamp(events[0][1]).date() == today:
            self.last.set_text("Last interruption at " + stamp(events[0][1]))
        else:
            self.last.set_text("Checks every 10 seconds" if kind != "paused" else "Checks paused")
        self.paint(self.bars, 356, 28, self.draw_bars)
        self.paint(self.badge, 68, 68, self.draw_badge)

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

    def message(self, title, text, action=None):
        dialog = Gtk.MessageDialog(transient_for=self.window, modal=True,
                                   destroy_with_parent=True, text=title)
        dialog.format_secondary_text(text)
        dialog.add_button("Leave unchanged" if action else "Close", Gtk.ResponseType.CLOSE)
        if action:
            dialog.add_button(action, Gtk.ResponseType.ACCEPT)
        dialog.set_default_response(Gtk.ResponseType.CLOSE)
        dialog.get_widget_for_response(Gtk.ResponseType.CLOSE).grab_focus()
        response = dialog.run()
        dialog.destroy()
        return response == Gtk.ResponseType.ACCEPT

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
        accepted = self.message(title, text, fix.title if fix else None)
        if generation != self.generation:
            return False
        if accepted and fix:
            self.detail.set_text("Running repair and verifying connection…")
            threading.Thread(target=self.repair_worker, args=(generation, kind, fix),
                             daemon=True).start()
        else:
            if fix:
                self.history.log_check("Repair declined", "No command was run.")
            self.resume_checks()
        return False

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
        self.message(title, text)
        self.resume_checks()
        return False

    def resume_checks(self):
        self.repairing = False
        self.trouble.set_sensitive(True)
        self.pause.set_sensitive(True)
        self.due = 0
        self.tick()

    def show_history(self, *_):
        dialog = Gtk.Dialog(title="Connection history", transient_for=self.window, modal=True)
        dialog.set_default_size(535, 360)
        dialog.add_button("Copy report", 1)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        scroll = Gtk.ScrolledWindow()
        view = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD,
                            left_margin=18, right_margin=18, top_margin=18, bottom_margin=18)
        report = self.history.report()
        view.get_buffer().set_text(report)
        scroll.add(view)
        dialog.get_content_area().pack_start(scroll, True, True, 0)
        dialog.show_all()
        if dialog.run() == 1:
            clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            clipboard.set_text(report, -1)
            clipboard.store()
        dialog.destroy()

    def toggle(self, *_):
        self.generation += 1
        self.history.reset()
        resume = self.kind == "paused"
        self.trouble.set_sensitive(resume)
        self.pause.set_label("Pause" if resume else "Resume")
        self.render("start" if resume else "paused", None)
        self.due = 0
        self.tick()

    def start(self):
        self.timer = GLib.timeout_add(1000, self.tick)
        self.tick()

    def tick(self):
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
            self.history.record(t, result[0])
            self.render(*result)
        return False

    def stop(self, *_):
        self.generation += 1
        if self.timer:
            GLib.source_remove(self.timer)
        self.history.db.close()


def activate(app):
    if app.get_windows():
        app.get_windows()[0].present()
        return
    folder = Path(GLib.get_user_state_dir()) / "netme"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    window = Gtk.ApplicationWindow(application=app)
    monitor = Monitor(window, History(folder / "history.sqlite"))
    window.show_all()
    monitor.start()


if __name__ == "__main__":
    app = Gtk.Application(application_id="io.github.MahanKenarroudi.NetMe")
    app.connect("activate", activate)
    app.run()
