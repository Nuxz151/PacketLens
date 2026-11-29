#!/usr/bin/env python3
"""PacketLens 3.5.1 — Linux network observatory and diagnostics."""

from collections import deque
import csv
from datetime import datetime
import json
from pathlib import Path
import subprocess
import threading
import time
import re
import sqlite3

import gi
gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk

import diagnostics_tools as diagnostics
import advanced_tools as advanced
import history_store
import localization
import pcap_reader
import reporting
import quality_tools


def counters():
    result = {}
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        name, data = line.split(":", 1)
        values = list(map(int, data.split()))
        result[name.strip()] = (values[0], values[8])
    return result


def rate(value):
    for unit in ("B/s", "KiB/s", "MiB/s", "GiB/s"):
        if value < 1024 or unit == "GiB/s":
            return f"{value:.1f} {unit}"
        value /= 1024


class App(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="org.packetlens.App")
        self.preferences = localization.load_preferences()
        self.language = self.preferences["language"]
        self.prev = {}
        self.last = time.monotonic()
        self.history = deque(maxlen=90)
        self.events = deque(maxlen=500)
        self.old_connections = None
        self.lines = []
        self.samples = []
        self.peak = [0, 0]
        self.pages = {}
        self.tools = {}
        self.ui_epoch = 0
        self.alerts = deque(maxlen=200)
        self.alert_last_seen = {}
        self.latency_samples = deque(maxlen=120)
        self.latency_enabled = False
        self.latency_pending = False
        self.latency_host = "1.1.1.1"
        self.last_poll = 0.0
        self.last_health = []
        self.pcap_info = None
        self.pcap_filename = None
        self.session_protocols = {"tcp": 0, "udp": 0}
        self.quality_monitor_on = False
        self.quality_probe_pending = False
        self.quality_probe_epoch = 0
        self.quality_last_probe_at = 0.0
        self.quality_last_state = None
        self.quality_window_hours = 24
        self.quality_chart_data = []
        self.last_quality_chart_refresh = 0.0
        try:
            self.store = history_store.HistoryStore()
        except (OSError, sqlite3.Error):
            self.store = None

    def t(self, key, **params):
        return localization.tr(self.language, key, **params)

    def do_activate(self):
        if getattr(self, "window", None):
            self.window.present()
            return
        self.window = Gtk.ApplicationWindow(application=self, title="PacketLens 3.5.1")
        self.window.set_default_size(1050, 730)
        settings = Gtk.Settings.get_default()
        if settings:
            settings.set_property("gtk-application-prefer-dark-theme", self.preferences["theme"] == "dark")
        self.build_ui()
        GLib.timeout_add_seconds(1, self.poll)
        GLib.timeout_add_seconds(5, self.sample_latency)
        GLib.timeout_add_seconds(5, self.probe_tick)

    def do_shutdown(self):
        if self.quality_monitor_on and self.store is not None:
            try:
                self.store.add_connectivity_event("stopped")
            except (OSError, sqlite3.Error):
                pass
        super().do_shutdown()

    def poll(self):
        now = time.monotonic()
        if now - self.last_poll >= self.preferences["interval"]:
            self.tick()
            self.last_poll = now
        return True

    def make_page(self, name, title):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.stack.add_titled(box, name, title)
        return box

    def text_panel(self, box):
        view = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_child(view)
        box.append(scroll)
        return view

    def put(self, key, value):
        if key in self.pages:
            self.pages[key].get_buffer().set_text(str(value))

    def put_tool(self, key, value):
        if key in self.tools:
            self.tools[key].get_buffer().set_text(str(value))

    def build_ui(self):
        self.ui_epoch += 1
        self.pages = {}
        self.tools = {}
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for prop, value in (("margin-top", 22), ("margin-bottom", 22),
                            ("margin-start", 24), ("margin-end", 24)):
            root.set_property(prop, value)
        header = Gtk.Box(spacing=12)
        logo_path = Path(__file__).resolve().parent / "assets" / "packetlens-48.png"
        if logo_path.exists():
            logo = Gtk.Image.new_from_file(str(logo_path))
            header.append(logo)
        title = Gtk.Label(label="PACKETLENS / " + self.t("subtitle"), xalign=0)
        title.add_css_class("title-1")
        header.append(title)
        root.append(header)
        body = Gtk.Box(spacing=16)
        body.set_vexpand(True)
        root.append(body)
        self.stack = Gtk.Stack()
        self.stack.set_hexpand(True)
        self.stack.set_vexpand(True)
        sidebar = Gtk.StackSidebar()
        sidebar.set_stack(self.stack)
        sidebar.set_size_request(190, -1)
        body.append(sidebar)
        body.append(self.stack)

        dash = self.make_page("dash", self.t("dashboard"))
        self.traffic_help_label = Gtk.Label(
            label=self.t("traffic_help", seconds=self.preferences["interval"]),
            xalign=0, wrap=True)
        dash.append(self.traffic_help_label)
        self.summary = Gtk.Label(xalign=0)
        self.summary.add_css_class("title-2")
        dash.append(self.summary)
        self.graph = Gtk.DrawingArea()
        self.graph.set_content_height(180)
        self.graph.set_draw_func(self.draw)
        dash.append(self.graph)
        latency_row = Gtk.Box(spacing=8)
        dash.append(latency_row)
        self.latency_label = Gtk.Label(label=self.t("latency_monitor_stopped"), xalign=0)
        self.latency_label.set_hexpand(True)
        latency_row.append(self.latency_label)
        self.latency_target = Gtk.Entry()
        self.latency_target.set_text(self.latency_host)
        self.latency_target.set_width_chars(13)
        latency_row.append(self.latency_target)
        self.latency_switch = Gtk.Button(label=self.t("latency_stop") if self.latency_enabled else self.t("latency_start"))
        self.latency_switch.connect("clicked", self.toggle_latency)
        latency_row.append(self.latency_switch)
        self.latency_graph = Gtk.DrawingArea()
        self.latency_graph.set_content_height(115)
        self.latency_graph.set_draw_func(self.draw_latency)
        dash.append(self.latency_graph)
        self.interfaces = Gtk.Label(xalign=0)
        self.interfaces.set_selectable(True)
        dash.append(self.interfaces)
        dash.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        quick = Gtk.Label(label=self.t("quickstart_title"), xalign=0)
        quick.add_css_class("heading")
        dash.append(quick)
        dash.append(Gtk.Label(label=self.t("quickstart"), xalign=0, wrap=True))

        self.build_tools_page(self.make_page("tools", self.t("tools")))
        self.build_quality_page(self.make_page("quality", self.t("quality_title")))

        conn = self.make_page("conn", self.t("connections"))
        conn.append(Gtk.Label(label=self.t("conn_help"), xalign=0, wrap=True))
        self.filter = Gtk.SearchEntry()
        self.filter.set_placeholder_text(self.t("conn_search"))
        self.filter.connect("search-changed", lambda *_: self.render_connections())
        conn.append(self.filter)
        self.protocol_filter = Gtk.DropDown.new_from_strings([self.t("filter_all"), "TCP", "UDP"])
        self.protocol_filter.connect("notify::selected", lambda *_: self.render_connections())
        conn.append(self.protocol_filter)
        self.view = self.text_panel(conn)

        self.build_advanced(self.make_page("advanced", self.t("advanced")))
        self.build_settings(self.make_page("settings", self.t("settings")))

        self.status = Gtk.Label(xalign=0)
        root.append(self.status)
        self.window.set_child(root)
        self.window.present()
        self.tick()
        if self.pcap_info is not None:
            self.packet_number.set_range(1, max(1, len(self.pcap_info["details"])))
            self.render_pcap()
            self.protocol_chart.queue_draw()
        self.show_alerts()
        self.show_uptime()
        self.load_quality_history()

    def make_tab(self, notebook, title):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        notebook.append_page(box, Gtk.Label(label=title))
        return box

    def build_tools_page(self, box):
        box.append(Gtk.Label(label=self.t("tools_help"), xalign=0, wrap=True))
        tabs = Gtk.Notebook()
        tabs.set_vexpand(True)
        tabs.set_scrollable(True)
        box.append(tabs)

        health = self.make_tab(tabs, self.t("health_tab"))
        health.append(Gtk.Label(label=self.t("health_help"), xalign=0, wrap=True))
        health_button = Gtk.Button(label=self.t("health_button"))
        health_button.connect("clicked", self.check_health)
        health.append(health_button)
        self.tools["health"] = self.text_panel(health)

        trace = self.make_tab(tabs, self.t("trace_tab"))
        trace.append(Gtk.Label(label=self.t("trace_help"), xalign=0, wrap=True))
        trace_row = Gtk.Box(spacing=8)
        trace.append(trace_row)
        self.trace_target = Gtk.Entry()
        self.trace_target.set_placeholder_text("example.org")
        self.trace_target.set_hexpand(True)
        trace_row.append(self.trace_target)
        trace_button = Gtk.Button(label=self.t("trace_button"))
        trace_button.connect("clicked", self.check_trace)
        trace_row.append(trace_button)
        self.tools["trace"] = self.text_panel(trace)

        dns = self.make_tab(tabs, self.t("dns_tab"))
        dns.append(Gtk.Label(label=self.t("dns_help"), xalign=0, wrap=True))
        row = Gtk.Box(spacing=8)
        dns.append(row)
        self.dns_entry = Gtk.Entry()
        self.dns_entry.set_placeholder_text("example.org")
        self.dns_entry.set_hexpand(True)
        row.append(self.dns_entry)
        btn = Gtk.Button(label=self.t("dns_button"))
        btn.connect("clicked", self.lookup_dns)
        row.append(btn)
        self.tools["dns"] = self.text_panel(dns)

        advanced_dns = self.make_tab(tabs, self.t("advanced_dns_tab"))
        advanced_dns.append(Gtk.Label(label=self.t("advanced_dns_help"), xalign=0, wrap=True))
        dns_row = Gtk.Box(spacing=8)
        advanced_dns.append(dns_row)
        self.advanced_dns_target = Gtk.Entry()
        self.advanced_dns_target.set_placeholder_text("example.org")
        self.advanced_dns_target.set_hexpand(True)
        dns_row.append(self.advanced_dns_target)
        dns_button = Gtk.Button(label=self.t("dns_button"))
        dns_button.connect("clicked", self.lookup_dns_advanced)
        dns_row.append(dns_button)
        self.tools["advanced_dns"] = self.text_panel(advanced_dns)

        ping = self.make_tab(tabs, self.t("ping_tab"))
        ping.append(Gtk.Label(label=self.t("ping_help"), xalign=0, wrap=True))
        row = Gtk.Box(spacing=8)
        ping.append(row)
        self.ping_entry = Gtk.Entry()
        self.ping_entry.set_placeholder_text("1.1.1.1")
        self.ping_entry.set_hexpand(True)
        row.append(self.ping_entry)
        btn = Gtk.Button(label=self.t("ping_button"))
        btn.connect("clicked", self.test_ping)
        row.append(btn)
        self.tools["ping"] = self.text_panel(ping)

        processes = self.make_tab(tabs, self.t("processes_tab"))
        processes.append(Gtk.Label(label=self.t("processes_help"), xalign=0, wrap=True))
        btn = Gtk.Button(label=self.t("refresh_data"))
        btn.connect("clicked", self.show_process_connections)
        processes.append(btn)
        self.tools["processes"] = self.text_panel(processes)

        grouped = self.make_tab(tabs, self.t("groups_tab"))
        grouped.append(Gtk.Label(label=self.t("groups_help"), xalign=0, wrap=True))
        refresh_groups = Gtk.Button(label=self.t("refresh_data"))
        refresh_groups.connect("clicked", self.show_process_groups)
        grouped.append(refresh_groups)
        self.tools["groups"] = self.text_panel(grouped)

        ports = self.make_tab(tabs, self.t("ports_tab"))
        ports.append(Gtk.Label(label=self.t("ports_help"), xalign=0, wrap=True))
        btn = Gtk.Button(label=self.t("refresh_data"))
        btn.connect("clicked", self.show_ports)
        ports.append(btn)
        self.tools["ports"] = self.text_panel(ports)

        firewall = self.make_tab(tabs, self.t("firewall_tab"))
        firewall.append(Gtk.Label(label=self.t("firewall_help"), xalign=0, wrap=True))
        firewall_button = Gtk.Button(label=self.t("refresh_data"))
        firewall_button.connect("clicked", self.show_firewall)
        firewall.append(firewall_button)
        self.tools["firewall"] = self.text_panel(firewall)

        ethernet = self.make_tab(tabs, self.t("ethernet_tab"))
        ethernet.append(Gtk.Label(label=self.t("ethernet_help"), xalign=0, wrap=True))
        eth_button = Gtk.Button(label=self.t("refresh_data"))
        eth_button.connect("clicked", self.show_ethernet)
        ethernet.append(eth_button)
        self.tools["ethernet"] = self.text_panel(ethernet)

        capture = self.make_tab(tabs, self.t("pcap_tab"))
        capture.append(Gtk.Label(label=self.t("pcap_help"), xalign=0, wrap=True))
        btn = Gtk.Button(label=self.t("pcap_open"))
        btn.connect("clicked", self.select_pcap)
        capture.append(btn)
        self.pcap_filter = Gtk.SearchEntry()
        self.pcap_filter.set_placeholder_text(self.t("pcap_filter_hint"))
        self.pcap_filter.connect("search-changed", lambda *_: self.render_pcap())
        capture.append(self.pcap_filter)
        inspector_row = Gtk.Box(spacing=8)
        capture.append(inspector_row)
        self.packet_number = Gtk.SpinButton.new_with_range(1, 60, 1)
        inspector_row.append(self.packet_number)
        detail_button = Gtk.Button(label=self.t("packet_inspect"))
        detail_button.connect("clicked", self.inspect_packet)
        inspector_row.append(detail_button)
        self.protocol_chart = Gtk.DrawingArea()
        self.protocol_chart.set_content_height(110)
        self.protocol_chart.set_draw_func(self.draw_protocols)
        capture.append(self.protocol_chart)
        self.tools["pcap"] = self.text_panel(capture)
        self.packet_detail_view = self.text_panel(capture)

    def build_quality_page(self, box):
        box.append(Gtk.Label(label=self.t("quality_intro"), xalign=0, wrap=True))
        tabs = Gtk.Notebook()
        tabs.set_scrollable(True)
        tabs.set_vexpand(True)
        box.append(tabs)

        diagnosis = self.make_tab(tabs, self.t("smart_tab"))
        diagnosis.append(Gtk.Label(label=self.t("smart_help"), xalign=0, wrap=True))
        run = Gtk.Button(label=self.t("smart_button"))
        run.connect("clicked", self.run_smart_diagnosis)
        diagnosis.append(run)
        self.tools["smart"] = self.text_panel(diagnosis)

        uptime = self.make_tab(tabs, self.t("uptime_tab"))
        uptime.append(Gtk.Label(label=self.t("uptime_help"), xalign=0, wrap=True))
        self.uptime_status = Gtk.Label(xalign=0)
        uptime.append(self.uptime_status)
        self.uptime_switch = Gtk.Button(label=self.t("uptime_stop") if self.quality_monitor_on
                                        else self.t("uptime_start"))
        self.uptime_switch.connect("clicked", self.toggle_uptime)
        uptime.append(self.uptime_switch)
        self.tools["uptime"] = self.text_panel(uptime)

        ethernet = self.make_tab(tabs, self.t("ethernet_plus_tab"))
        ethernet.append(Gtk.Label(label=self.t("ethernet_plus_help"), xalign=0, wrap=True))
        btn = Gtk.Button(label=self.t("refresh_data"))
        btn.connect("clicked", self.run_ethernet_detail)
        ethernet.append(btn)
        self.tools["ethernet_plus"] = self.text_panel(ethernet)

        apps = self.make_tab(tabs, self.t("bandwidth_tab"))
        apps.append(Gtk.Label(label=self.t("bandwidth_help"), xalign=0, wrap=True))
        btn = Gtk.Button(label=self.t("bandwidth_button"))
        btn.connect("clicked", self.run_app_bandwidth)
        apps.append(btn)
        self.tools["bandwidth"] = self.text_panel(apps)

        dns = self.make_tab(tabs, self.t("dns_benchmark_tab"))
        dns.append(Gtk.Label(label=self.t("dns_benchmark_help"), xalign=0, wrap=True))
        row = Gtk.Box(spacing=8)
        dns.append(row)
        self.dns_benchmark_target = Gtk.Entry()
        self.dns_benchmark_target.set_text("example.org")
        self.dns_benchmark_target.set_hexpand(True)
        row.append(self.dns_benchmark_target)
        btn = Gtk.Button(label=self.t("dns_benchmark_button"))
        btn.connect("clicked", self.run_dns_benchmark)
        row.append(btn)
        self.tools["dns_benchmark"] = self.text_panel(dns)

        history = self.make_tab(tabs, self.t("quality_history_tab"))
        history.append(Gtk.Label(label=self.t("quality_history_help"), xalign=0, wrap=True))
        row = Gtk.Box(spacing=8)
        history.append(row)
        self.quality_period = Gtk.DropDown.new_from_strings(["24 h", "7 days"])
        self.quality_period.set_selected(0 if self.quality_window_hours == 24 else 1)
        self.quality_period.connect("notify::selected", self.change_quality_period)
        row.append(self.quality_period)
        btn = Gtk.Button(label=self.t("refresh_data"))
        btn.connect("clicked", self.load_quality_history)
        row.append(btn)
        start = Gtk.Button(label=self.t("quality_collect_button"))
        start.connect("clicked", self.start_quality_collection)
        row.append(start)
        self.quality_summary = Gtk.Label(xalign=0, wrap=True)
        history.append(self.quality_summary)
        self.quality_graph = Gtk.DrawingArea()
        self.quality_graph.set_content_height(230)
        self.quality_graph.set_hexpand(True)
        self.quality_graph.set_draw_func(self.draw_quality_history)
        history.append(self.quality_graph)

    def build_advanced(self, box):
        box.append(Gtk.Label(label=self.t("advanced_help"), xalign=0, wrap=True))
        notebook = Gtk.Notebook()
        notebook.set_vexpand(True)
        notebook.set_scrollable(True)
        box.append(notebook)
        for key, title in (
            ("stats", "stats_tab"), ("interfaces", "interfaces_tab"),
            ("history", "history_tab"), ("map", "map_tab"),
            ("saved_history", "saved_history_tab"), ("alerts", "alerts_tab"),
            ("diagnostics", "diagnostics_tab"), ("reports", "reports_tab"),
        ):
            tab = self.make_tab(notebook, self.t(title))
            if key == "saved_history":
                btn = Gtk.Button(label=self.t("history_button"))
                btn.connect("clicked", self.load_saved_history)
                tab.append(btn)
            if key == "alerts":
                btn = Gtk.Button(label=self.t("refresh_data"))
                btn.connect("clicked", self.show_alerts)
                tab.append(btn)
            if key == "diagnostics":
                btn = Gtk.Button(label=self.t("diagnose_button"))
                btn.connect("clicked", self.diagnose)
                tab.append(btn)
            if key == "reports":
                for fmt in ("json", "csv", "html", "pdf"):
                    btn = Gtk.Button(label=self.t("export_button", format=fmt.upper()))
                    btn.connect("clicked", lambda _, f=fmt: self.export(f))
                    tab.append(btn)
            self.pages[key] = self.text_panel(tab)

    def build_settings(self, box):
        header = Gtk.Label(label=self.t("settings_title"), xalign=0)
        header.add_css_class("title-2")
        box.append(header)
        box.append(Gtk.Label(label=self.t("language_label"), xalign=0))
        self.dropdown = Gtk.DropDown.new_from_strings(localization.LANGUAGE_NAMES)
        self.dropdown.set_selected(localization.LANGUAGES.index(self.language))
        self.dropdown.connect("notify::selected", self.change_language)
        box.append(self.dropdown)
        box.append(Gtk.Label(label=self.t("language_help"), xalign=0, wrap=True))
        box.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        box.append(Gtk.Label(label=self.t("interval_setting"), xalign=0))
        self.interval_dropdown = Gtk.DropDown.new_from_strings(["1s", "2s", "5s", "10s"])
        self.interval_dropdown.set_selected((1, 2, 5, 10).index(self.preferences["interval"]))
        self.interval_dropdown.connect("notify::selected", self.change_interval)
        box.append(self.interval_dropdown)
        box.append(Gtk.Label(label=self.t("ping_threshold_setting"), xalign=0))
        self.ping_spin = Gtk.SpinButton.new_with_range(50, 2000, 25)
        self.ping_spin.set_value(self.preferences["ping_alert_ms"])
        self.ping_spin.connect("value-changed", self.change_ping_threshold)
        box.append(self.ping_spin)
        box.append(Gtk.Label(label=self.t("traffic_threshold_setting"), xalign=0))
        self.traffic_spin = Gtk.SpinButton.new_with_range(1, 1000, 5)
        self.traffic_spin.set_value(self.preferences["traffic_alert_mbps"])
        self.traffic_spin.connect("value-changed", self.change_traffic_threshold)
        box.append(self.traffic_spin)
        box.append(Gtk.Label(label=self.t("theme_setting"), xalign=0))
        self.theme_dropdown = Gtk.DropDown.new_from_strings([self.t("dark"), self.t("light")])
        self.theme_dropdown.set_selected(0 if self.preferences["theme"] == "dark" else 1)
        self.theme_dropdown.connect("notify::selected", self.change_theme)
        box.append(self.theme_dropdown)
        box.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        box.append(Gtk.Label(label=self.t("settings_privacy"), xalign=0, wrap=True))
        box.append(Gtk.Label(label=self.t("settings_version"), xalign=0))

    def change_language(self, dropdown, *_):
        new = localization.LANGUAGES[dropdown.get_selected()]
        if new == self.language:
            return
        try:
            localization.save_language(new)
        except OSError as exc:
            self.status.set_text(self.t("unexpected_error", error=exc))
            return
        self.language = new
        self.preferences["language"] = new
        self.build_ui()
        self.stack.set_visible_child_name("settings")

    def save_pref(self, key, value):
        try:
            self.preferences = localization.save_preferences({key: value})
        except (OSError, ValueError) as exc:
            self.status.set_text(self.t("unexpected_error", error=exc))

    def change_interval(self, dropdown, *_):
        self.save_pref("interval", (1, 2, 5, 10)[dropdown.get_selected()])
        self.traffic_help_label.set_text(
            self.t("traffic_help", seconds=self.preferences["interval"]))
        self.render_connections()

    def change_ping_threshold(self, spin):
        self.save_pref("ping_alert_ms", spin.get_value_as_int())

    def change_traffic_threshold(self, spin):
        self.save_pref("traffic_alert_mbps", spin.get_value_as_int())

    def change_theme(self, dropdown, *_):
        value = "dark" if dropdown.get_selected() == 0 else "light"
        self.save_pref("theme", value)
        gtk_settings = Gtk.Settings.get_default()
        if gtk_settings:
            gtk_settings.set_property("gtk-application-prefer-dark-theme", value == "dark")

    def async_tool(self, key, action):
        epoch = self.ui_epoch
        self.put_tool(key, self.t("working"))

        def worker():
            try:
                result = action()
            except (diagnostics.ToolError, pcap_reader.PcapError, OSError, ValueError) as exc:
                result = self.t("tool_error", error=exc)
            GLib.idle_add(self.complete_tool, key, result, epoch)

        threading.Thread(target=worker, daemon=True).start()

    def complete_tool(self, key, result, epoch):
        if epoch == self.ui_epoch:
            self.put_tool(key, result)
        return False

    def lookup_dns(self, *_):
        host = self.dns_entry.get_text()
        def job():
            addresses = diagnostics.dns_lookup(host)
            return self.t("dns_result", host=host, count=len(addresses)) + "\n\n" + "\n".join(addresses)
        self.async_tool("dns", job)

    def lookup_dns_advanced(self, *_):
        target = self.advanced_dns_target.get_text()
        def job():
            records = advanced.dns_records(target)
            lines = [self.t("advanced_dns_result", host=target)]
            for kind, values in records.items():
                lines.append(f"\n{kind}:")
                lines.extend(values or [self.t("no_records")])
            return "\n".join(lines)
        self.async_tool("advanced_dns", job)

    def check_health(self, *_):
        epoch = self.ui_epoch
        self.put_tool("health", self.t("working"))
        def worker():
            try:
                results = advanced.network_health()
                GLib.idle_add(self.health_ready, results, epoch)
            except (diagnostics.ToolError, OSError, ValueError) as exc:
                GLib.idle_add(self.complete_tool, "health",
                              self.t("tool_error", error=exc), epoch)
        threading.Thread(target=worker, daemon=True).start()

    def health_ready(self, results, epoch):
        if epoch != self.ui_epoch:
            return False
        self.last_health = results
        lines = [self.t("health_result")]
        for name, good, detail in results:
            symbol = "✓" if good is True else "✗" if good is False else "?"
            lines.append(f"{symbol}  {name}: {detail}")
        lines.append(self.t("health_icmp_note"))
        self.put_tool("health", "\n".join(lines))
        if any(good is False for name, good, _ in results if name in ("DNS resolver", "IPv4 default route")):
            self.record_alert(self.t("alert_health"))
        return False

    def check_trace(self, *_):
        target = self.trace_target.get_text()
        self.async_tool("trace", lambda: advanced.trace_route(target))

    def test_ping(self, *_):
        host = self.ping_entry.get_text()
        self.async_tool("ping", lambda: diagnostics.ping_host(host))

    def show_process_connections(self, *_):
        def job():
            rows = diagnostics.process_connections()
            if not rows:
                return self.t("processes_empty")
            lines = [self.t("processes_header")]
            for row in rows:
                lines.append(f"{row['protocol']} {row['state']}   {row['local']} → {row['remote']}   [{row['process']}]")
            return "\n".join(lines)
        self.async_tool("processes", job)

    def show_process_groups(self, *_):
        def job():
            groups = advanced.processes_grouped()
            if not groups:
                return self.t("processes_empty")
            return self.t("groups_header") + "\n" + "\n".join(
                f"{name}: {count}" for name, count in groups.most_common()
            )
        self.async_tool("groups", job)

    def show_firewall(self, *_):
        self.async_tool("firewall", advanced.firewall_view)

    def show_ethernet(self, *_):
        def job():
            rows = advanced.ethernet_diagnostics()
            if not rows:
                return self.t("ethernet_empty")
            lines = []
            for d in rows:
                lines.append(
                    f"{d['interface']} ({d['state']})\n"
                    f"MTU: {d['mtu']}  •  Speed: {d['speed_mbps']} Mbps  •  Duplex: {d['duplex']}\n"
                    f"RX errors: {d['rx_errors']}  •  TX errors: {d['tx_errors']}\n"
                    f"RX dropped: {d['rx_dropped']}  •  TX dropped: {d['tx_dropped']}\n"
                )
            return "\n".join(lines)
        self.async_tool("ethernet", job)

    def show_ports(self, *_):
        def job():
            ports = diagnostics.listening_ports()
            if not ports:
                return self.t("ports_empty")
            lines = [self.t("ports_header")]
            for item in ports:
                lines.append(f"{item['protocol']}   {item['state']}   {item['local']}")
            return "\n".join(lines)
        self.async_tool("ports", job)

    def select_pcap(self, *_):
        dialog = Gtk.FileDialog()
        dialog.set_title(self.t("pcap_open"))
        dialog.open(self.window, None, self.pcap_selected)

    def pcap_selected(self, dialog, result):
        try:
            chosen = dialog.open_finish(result)
        except GLib.Error:
            return  # User cancelled.
        path = chosen.get_path()
        if not path:
            self.put_tool("pcap", self.t("pcap_local_only"))
            return
        epoch = self.ui_epoch
        self.put_tool("pcap", self.t("working"))
        def worker():
            try:
                info = pcap_reader.inspect_pcap(path)
                GLib.idle_add(self.pcap_ready, info, path, epoch)
            except (pcap_reader.PcapError, OSError, ValueError) as exc:
                GLib.idle_add(self.complete_tool, "pcap",
                              self.t("tool_error", error=exc), epoch)
        threading.Thread(target=worker, daemon=True).start()

    def pcap_ready(self, info, path, epoch):
        if epoch != self.ui_epoch:
            return False
        self.pcap_info = info
        self.pcap_filename = Path(path).name
        self.packet_number.set_range(1, max(1, len(info["details"])))
        self.render_pcap()
        self.protocol_chart.queue_draw()
        return False

    def render_pcap(self):
        info = self.pcap_info
        if not info:
            return
        lines = [self.t("pcap_summary", name=self.pcap_filename,
                        packets=info["packets"], bytes=info["bytes"])]
        if info["limited"]:
            lines.append(self.t("pcap_limited"))
        lines.append("\n" + self.t("pcap_types"))
        for name, count in info["types"].most_common():
            lines.append(f"{name}: {count}")
        lines.append("\n" + self.t("pcap_samples"))
        query = self.pcap_filter.get_text().lower()
        shown = 0
        for index, stamp, proto, src, dst, length in info["sample"]:
            text = f"#{index} {stamp} {proto} {src} → {dst} ({length} B)"
            if query and query not in text.lower():
                continue
            lines.append(text)
            shown += 1
        if not shown:
            lines.append(self.t("no_records"))
        self.put_tool("pcap", "\n".join(lines))

    def inspect_packet(self, *_):
        if not self.pcap_info:
            self.packet_detail_view.get_buffer().set_text(self.t("pcap_open"))
            return
        number = self.packet_number.get_value_as_int()
        match = next((detail for detail in self.pcap_info["details"]
                      if detail["number"] == number), None)
        if match is None:
            self.packet_detail_view.get_buffer().set_text(self.t("packet_unavailable"))
            return
        lines = [self.t("packet_details", number=number)]
        lines.extend(f"{key}: {value}" for key, value in match.items() if key != "number")
        self.packet_detail_view.get_buffer().set_text("\n".join(lines))

    def draw_protocols(self, area, cr, width, height):
        cr.set_source_rgb(.05, .09, .12)
        cr.paint()
        if not self.pcap_info:
            return
        popular = self.pcap_info["types"].most_common(6)
        peak = max([1] + [n for _, n in popular])
        for index, (name, count) in enumerate(popular):
            y = 7 + index * (height - 12) / max(1, len(popular))
            bar_height = max(6, (height - 20) / max(1, len(popular)) - 4)
            cr.set_source_rgb(.23, .82, .65)
            cr.rectangle(130, y, max(1, (width - 150) * count / peak), bar_height)
            cr.fill()
            cr.set_source_rgb(.90, .96, .97)
            cr.set_font_size(10)
            cr.move_to(5, y + bar_height - 1)
            cr.show_text(name[:22])

    def diagnose(self, *_):
        def worker():
            try:
                info = diagnostics.local_configuration()
                text = (
                    "ADDRESSES\n" + info["addresses"] + "\n\nIPv4 ROUTES\n"
                    + info["routes_ipv4"] + "\n\nIPv6 ROUTES\n"
                    + info["routes_ipv6"] + "\n\nDNS SERVERS\n"
                    + "\n".join(info["dns_servers"])
                )
            except (diagnostics.ToolError, OSError) as exc:
                text = self.t("tool_error", error=exc)
            GLib.idle_add(self.put, "diagnostics", text)
        threading.Thread(target=worker, daemon=True).start()

    def load_saved_history(self, *_):
        if self.store is None:
            self.put("saved_history", self.t("history_unavailable"))
            return
        try:
            summary = self.store.summary()
            records = self.store.recent(limit=30)
        except (OSError, sqlite3.Error) as exc:
            self.put("saved_history", self.t("tool_error", error=exc))
            return
        lines = [
            self.t("persistent_summary", count=summary["count"],
                   down=rate(summary["avg_rx"]), up=rate(summary["avg_tx"]),
                   peak=rate(summary["peak_rx"])),
        ]
        for timestamp, down, up, tcp, udp in records:
            stamp = datetime.fromtimestamp(timestamp).strftime("%m-%d %H:%M:%S")
            lines.append(f"{stamp}  ↓{rate(down)} ↑{rate(up)}  TCP {tcp}  UDP {udp}")
        self.put("saved_history", "\n".join(lines))

    def record_alert(self, message):
        now = time.monotonic()
        alert_kind = message.split(":", 1)[0]
        if now - self.alert_last_seen.get(alert_kind, -1e9) < 90:
            return
        self.alert_last_seen[alert_kind] = now
        self.alerts.append(datetime.now().strftime("%H:%M:%S") + "  " + message)
        self.show_alerts()

    def show_alerts(self, *_):
        self.put("alerts", "\n".join(reversed(self.alerts)) if self.alerts else self.t("no_alerts"))

    def run_smart_diagnosis(self, *_):
        def job():
            result = quality_tools.smart_diagnosis()
            flag = lambda value: self.t("smart_yes") if value is True else (
                self.t("smart_no") if value is False else self.t("smart_unknown"))
            lines = [self.t("smart_diagnosis_title"),
                     self.t("smart_link_status", value=flag(result["link"])),
                     self.t("smart_route_status", value=flag(result["route"])),
                     self.t("smart_dns_status", value=flag(result["dns"])),
                     self.t("smart_tcp_status", value=flag(result["tcp"])),
                     "", self.t("smart_issue_" + result["issue"])]
            if result["wired"]:
                lines.append("\n" + "\n".join(
                    f"{item['interface']}: {item['state']} • {item['speed_mbps']} Mb/s"
                    for item in result["wired"]))
            lines.append("\n" + self.t("smart_disclaimer"))
            return "\n".join(lines)
        self.async_tool("smart", job)

    def run_ethernet_detail(self, *_):
        def job():
            rows = quality_tools.ethernet_details()
            if not rows:
                return self.t("ethernet_empty")
            lines = []
            for row in rows:
                lines.extend([
                    f"{row['interface']} / {row['state']} / {row['driver']}",
                    f"Speed: {row['speed_mbps']} Mb/s • Duplex: {row['duplex']}",
                    f"RX/TX errors: {row['rx_errors']} / {row['tx_errors']}",
                    f"RX/TX drops: {row['rx_dropped']} / {row['tx_dropped']}",
                    f"CRC errors: {row.get('crc_errors') if row.get('crc_errors') is not None else '?'}",
                    f"Carrier changes: {row.get('carrier_changes') if row.get('carrier_changes') is not None else '?'}",
                ])
                if row.get("limited_link"):
                    lines.append(self.t("ethernet_speed_note"))
                lines.append("")
            return "\n".join(lines)
        self.async_tool("ethernet_plus", job)

    def run_app_bandwidth(self, *_):
        def job():
            measurements = quality_tools.application_bandwidth(authorize=True)
            if not measurements:
                return self.t("bandwidth_empty")
            return self.t("bandwidth_result") + "\n\n" + "\n".join(
                f"{item['program']} (PID {item['pid']})\n"
                f"   ↑ {item['sent_kib']:.2f} KiB/s   ↓ {item['received_kib']:.2f} KiB/s"
                for item in measurements[:25]
            )
        self.async_tool("bandwidth", job)

    def run_dns_benchmark(self, *_):
        target = self.dns_benchmark_target.get_text()
        def job():
            results = quality_tools.dns_benchmark(target)
            lines = [self.t("dns_benchmark_result", host=target)]
            for result in results:
                latency = (f"{result['median']:.1f} ms" if result['median'] is not None
                           else self.t("dns_benchmark_failed"))
                lines.append(f"{result['name']} ({result['ip']}): {latency} "
                             f"[{result['ok']}/{result['attempts']}]")
            lines.append("\n" + self.t("dns_benchmark_note"))
            return "\n".join(lines)
        self.async_tool("dns_benchmark", job)

    def toggle_uptime(self, *_):
        self.quality_probe_epoch += 1
        if self.quality_monitor_on:
            self.quality_monitor_on = False
            self.uptime_switch.set_label(self.t("uptime_start"))
            self.uptime_status.set_text(self.t("uptime_paused"))
            if self.store is not None and self.quality_last_state is not None:
                try:
                    self.store.add_connectivity_event("stopped")
                except (OSError, sqlite3.Error):
                    self.store = None
            self.quality_last_state = None
            self.show_uptime()
            return
        self.quality_monitor_on = True
        self.quality_last_state = None
        self.quality_last_probe_at = 0
        self.uptime_switch.set_label(self.t("uptime_stop"))
        self.uptime_status.set_text(self.t("uptime_checking"))
        self.probe_tick()

    def probe_tick(self):
        if not self.quality_monitor_on or self.quality_probe_pending:
            return True
        now = time.monotonic()
        if now - self.quality_last_probe_at < 30:
            return True
        self.quality_last_probe_at = now
        self.quality_probe_pending = True
        epoch = self.quality_probe_epoch

        def worker():
            online = quality_tools.probe_connectivity()
            GLib.idle_add(self.probe_ready, online, epoch)
        threading.Thread(target=worker, daemon=True).start()
        return True

    def probe_ready(self, online, epoch):
        self.quality_probe_pending = False
        if not self.quality_monitor_on or epoch != self.quality_probe_epoch:
            return False
        state = "online" if online else "offline"
        self.uptime_status.set_text(self.t("uptime_online") if online else self.t("uptime_offline"))
        if state != self.quality_last_state:
            if self.store is not None:
                try:
                    self.store.add_connectivity_event(state)
                except (OSError, sqlite3.Error):
                    self.store = None
            if not online:
                self.record_alert(self.t("alert_uptime_loss"))
            self.quality_last_state = state
            self.show_uptime()
        return False

    def show_uptime(self):
        if self.store is None:
            self.put_tool("uptime", self.t("history_unavailable"))
            return
        try:
            events = self.store.connectivity_events()
        except (OSError, sqlite3.Error):
            self.put_tool("uptime", self.t("history_unavailable"))
            return
        lines = [self.t("uptime_events_heading")]
        offline_since = None
        for stamp, state in events:
            label = self.t("uptime_event_" + state)
            if state == "offline":
                offline_since = stamp
            elif state == "online" and offline_since is not None:
                duration = round(stamp - offline_since)
                label += " • " + self.t("uptime_duration", seconds=duration)
                offline_since = None
            elif state == "stopped":
                offline_since = None
            lines.append(f"{datetime.fromtimestamp(stamp):%m-%d %H:%M:%S}  {label}")
        if not events:
            lines.append(self.t("uptime_no_events"))
        self.put_tool("uptime", "\n".join(lines))
        if hasattr(self, "uptime_status") and not self.quality_monitor_on:
            self.uptime_status.set_text(self.t("uptime_paused"))

    def change_quality_period(self, dropdown, *_):
        self.quality_window_hours = 24 if dropdown.get_selected() == 0 else 168
        self.load_quality_history()

    def start_quality_collection(self, *_):
        if not self.latency_enabled:
            self.toggle_latency()
        self.load_quality_history()
        if self.latency_enabled and not self.quality_chart_data:
            self.quality_summary.set_text(self.t("quality_waiting"))

    def load_quality_history(self, *_):
        if not hasattr(self, "quality_summary"):
            return
        if self.store is None:
            self.quality_summary.set_text(self.t("history_unavailable"))
            return
        try:
            info = self.store.quality_summary(self.quality_window_hours)
            self.quality_chart_data = self.store.quality_buckets(self.quality_window_hours)
        except (OSError, sqlite3.Error):
            self.quality_summary.set_text(self.t("history_unavailable"))
            return
        self.quality_summary.set_text(self.t(
            "quality_summary_text", count=info["samples"],
            latency=round(info["average"], 1), loss=round(info["loss_pct"], 1)))
        self.quality_graph.queue_draw()

    def draw_quality_history(self, area, cr, width, height):
        cr.set_source_rgb(.05, .08, .11)
        cr.paint()
        rows = self.quality_chart_data
        if not rows:
            return
        max_latency = max([50] + [avg for _, avg, _, _ in rows if avg is not None])
        duration = self.quality_window_hours * 3600
        end = time.time()
        begin = end - duration
        cr.set_line_width(1)
        for y_fraction in (.25, .50, .75):
            cr.set_source_rgb(.16, .24, .27)
            cr.move_to(0, height * y_fraction)
            cr.line_to(width, height * y_fraction)
            cr.stroke()
        for stamp, avg, total, successes in rows:
            x = max(0, min(width, width * (stamp - begin) / duration))
            if successes < total:
                cr.set_source_rgb(.98, .37, .35)
                cr.rectangle(x, height - 6, 3, 6)
                cr.fill()
        cr.set_line_width(2)
        cr.set_source_rgb(.30, .89, .72)
        active = False
        for stamp, avg, total, successes in rows:
            x = max(0, min(width, width * (stamp - begin) / duration))
            if avg is None:
                active = False
                continue
            y = height - 12 - (height - 22) * min(avg / max_latency, 1)
            if not active:
                cr.move_to(x, y)
            else:
                cr.line_to(x, y)
            active = True
        cr.stroke()

    def toggle_latency(self, *_):
        if self.latency_enabled:
            self.latency_enabled = False
            self.latency_switch.set_label(self.t("latency_start"))
            self.latency_label.set_text(self.t("latency_monitor_stopped"))
            return
        try:
            self.latency_host = diagnostics.validate_target(self.latency_target.get_text())
        except diagnostics.ToolError as exc:
            self.latency_label.set_text(str(exc))
            return
        self.latency_enabled = True
        self.latency_switch.set_label(self.t("latency_stop"))
        self.sample_latency()

    def sample_latency(self):
        if not self.latency_enabled or self.latency_pending:
            return True
        self.latency_pending = True
        epoch = self.ui_epoch
        host = self.latency_host
        def worker():
            try:
                proc = subprocess.run(["ping", "-n", "-c", "1", "-W", "2", host],
                                      capture_output=True, text=True, timeout=4)
                match = re.search(r"time[=<]([\d.]+)\s*ms", proc.stdout)
                value = float(match.group(1)) if match and proc.returncode == 0 else None
            except (OSError, subprocess.SubprocessError):
                value = None
            GLib.idle_add(self.latency_ready, value, epoch)
        threading.Thread(target=worker, daemon=True).start()
        return True

    def latency_ready(self, value, epoch):
        self.latency_pending = False
        if not self.latency_enabled or epoch != self.ui_epoch:
            return False
        self.latency_samples.append(value)
        if self.store is not None:
            try:
                self.store.add_quality(value)
            except (OSError, sqlite3.Error, ValueError):
                self.store = None
        if time.monotonic() - self.last_quality_chart_refresh >= 60:
            self.last_quality_chart_refresh = time.monotonic()
            self.load_quality_history()
        if value is None:
            self.latency_label.set_text(self.t("latency_lost"))
            self.record_alert(self.t("alert_packet_loss"))
        else:
            self.latency_label.set_text(self.t("latency_value", value=round(value, 1)))
            if value > self.preferences["ping_alert_ms"]:
                self.record_alert(self.t("alert_high_latency", value=round(value, 1)))
        self.latency_graph.queue_draw()
        return False

    def draw_latency(self, area, cr, width, height):
        cr.set_source_rgb(.05, .09, .12)
        cr.paint()
        values = list(self.latency_samples)
        if not values:
            return
        peak = max([50.0] + [v for v in values if v is not None])
        cr.set_source_rgb(.25, .85, .70)
        cr.set_line_width(2)
        active = False
        for index, value in enumerate(values):
            if value is None:
                active = False
                continue
            x = index * width / max(1, len(values) - 1)
            y = height - 5 - (height - 10) * value / peak
            if not active:
                cr.move_to(x, y)
            else:
                cr.line_to(x, y)
            active = True
        cr.stroke()

    def export(self, fmt):
        try:
            folder = Path.home() / "PacketLens-reports"
            folder.mkdir(exist_ok=True)
            path = folder / (datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "." + fmt)
            if fmt == "html":
                reporting.save_html(path, self.samples, list(self.alerts))
            elif fmt == "pdf":
                reporting.save_pdf(path, self.samples, list(self.alerts))
            else:
                with path.open("x", encoding="utf-8", newline="") as file:
                    if fmt == "json":
                        json.dump(self.samples, file, indent=2)
                    else:
                        writer = csv.DictWriter(file, fieldnames=("time", "rx_Bps", "tx_Bps", "tcp", "udp"))
                        writer.writeheader()
                        writer.writerows(self.samples)
            self.put("reports", self.t("report_saved", path=path))
        except (OSError, RuntimeError) as exc:
            self.put("reports", self.t("report_error", error=exc))

    def render_connections(self):
        query = self.filter.get_text().lower()
        kind = ("", "tcp", "udp")[self.protocol_filter.get_selected()]
        shown = [item for item in self.lines
                 if query in item.lower() and (not kind or item.lower().startswith(kind))]
        self.view.get_buffer().set_text(self.t("conn_header") + "\n" + "\n".join(shown))
        self.status.set_text(self.t("conn_status", shown=len(shown),
                                    total=len(self.lines), seconds=self.preferences["interval"]))

    def draw(self, area, cr, width, height):
        cr.set_source_rgb(.055, .08, .10)
        cr.paint()
        cr.set_line_width(1)
        for i in range(1, 5):
            cr.set_source_rgb(.15, .21, .24)
            cr.move_to(0, height * i / 5)
            cr.line_to(width, height * i / 5)
            cr.stroke()
        values = list(self.history)
        peak = max([1] + [max(value) for value in values])
        for index, color in enumerate(((.2, .9, .75), (.95, .62, .25))):
            cr.set_source_rgb(*color)
            cr.set_line_width(2)
            for i, value in enumerate(values):
                x = width * i / 89
                y = height - 8 - (height - 16) * value[index] / peak
                if i == 0:
                    cr.move_to(x, y)
                else:
                    cr.line_to(x, y)
            cr.stroke()

    def refresh_connections(self):
        try:
            result = subprocess.run(["ss", "-H", "-tun"], capture_output=True,
                                    text=True, timeout=2, check=True)
            self.lines = result.stdout.splitlines()
            self.render_connections()
            current = set()
            peers = {}
            protocols = {"tcp": 0, "udp": 0}
            for line in self.lines:
                fields = line.split()
                if len(fields) < 6:
                    continue
                proto, state, _, _, local, remote = fields[:6]
                protocols[proto] = protocols.get(proto, 0) + 1
                current.add((proto, local, remote))
                peers[remote] = peers.get(remote, 0) + 1
            stamp = datetime.now().strftime("%H:%M:%S")
            if self.old_connections is not None:
                for item in sorted(current - self.old_connections):
                    self.events.append((stamp, "opened", item))
                for item in sorted(self.old_connections - current):
                    self.events.append((stamp, "closed", item))
            self.old_connections = current
            entries = [f"{ts} {self.t(action):<10} {' '.join(item)}"
                       for ts, action, item in reversed(self.events)]
            self.put("history", self.t("history_heading") + "\n" + "\n".join(entries))
            self.put("map", self.t("map_heading") + "\n" +
                     "\n".join(f"{peer} ({n})" for peer, n in sorted(peers.items())))
            rx, tx = self.history[-1]
            self.peak = [max(self.peak[0], rx), max(self.peak[1], tx)]
            self.samples.append({
                "time": datetime.now().isoformat(), "rx_Bps": round(rx, 2),
                "tx_Bps": round(tx, 2), "tcp": protocols["tcp"], "udp": protocols["udp"],
            })
            self.samples = self.samples[-3600:]
            self.session_protocols = protocols
            if self.store is not None:
                try:
                    self.store.add(rx, tx, protocols["tcp"], protocols["udp"])
                except (OSError, ValueError, sqlite3.Error):
                    self.store = None
            self.put("stats", self.t("stats_text", tcp=protocols["tcp"], udp=protocols["udp"],
                                     rx=rate(self.peak[0]), tx=rate(self.peak[1]),
                                     count=len(self.samples)))
        except (OSError, subprocess.SubprocessError) as exc:
            self.status.set_text(self.t("status_error", error=exc))

    def tick(self):
        try:
            now = time.monotonic()
            current = counters()
            dt = max(.01, now - self.last)
            rx, tx = 0, 0
            rows = []
            for name, (received, sent) in current.items():
                old_received, old_sent = self.prev.get(name, (received, sent))
                down = max(0, received - old_received) / dt
                up = max(0, sent - old_sent) / dt
                rows.append(self.t("interface_rate", name=name, rx=rate(down), tx=rate(up)))
                if name != "lo":
                    rx += down
                    tx += up
            self.prev = current
            self.last = now
            self.history.append((rx, tx))
            if max(rx, tx) * 8 / 1_000_000 >= self.preferences["traffic_alert_mbps"]:
                self.record_alert(self.t("alert_traffic", value=round(max(rx, tx) * 8 / 1_000_000, 1)))
            self.summary.set_text(f"{self.t('download')} ↓ {rate(rx)}    {self.t('upload')} ↑ {rate(tx)}")
            self.interfaces.set_text("\n".join(rows))
            self.graph.queue_draw()
            self.put("interfaces", "\n\n".join(
                self.t("interface_total", name=name, rx=f"{received:,}", tx=f"{sent:,}")
                for name, (received, sent) in current.items()
            ))
            self.refresh_connections()
        except OSError as exc:
            self.status.set_text(self.t("unexpected_error", error=exc))
        return True


if __name__ == "__main__":
    App().run(None)
