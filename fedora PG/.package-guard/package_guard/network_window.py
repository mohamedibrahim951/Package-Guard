from __future__ import annotations

import os
import tempfile
import threading
import json
import re
import hashlib
from datetime import datetime, timezone
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk, GLib, Gdk

from .analysis import analyze_removal
from .transaction import (apply_removal, format_removal_command, manager_label, preview_removal, verify_removal)
from .dnf_backend import dnf_command_name
from .core import load_database, whitelist_path as user_whitelist_path
from .model import is_library_package, parse_package_names, resolve_installed_names
from .network import (
    RELATION_KINDS, choose_initial_root, classify_nodes,
    expand_network, render_png, render_svg, render_mermaid, render_network_text,
)
from .simple_review import build_simple_review_sections, build_result_report
from .purge_list import parse_purge_list_text
from .script import build_removal_script
from .theme import install_theme


class PackageGuardWindow(Gtk.ApplicationWindow):
    """PNN-style Package Guard desktop interface.

    The network preview is rasterized with Pillow and shown with Gtk.Picture.
    SVG is retained only as a vector export format. Package lists are paginated
    and graph refreshes are debounced to keep GTK responsive on large systems.
    """

    GRAPH_LIMIT = None
    FULL_GRAPH_LIMIT = None
    GRAPH_BATCH_SIZE = 60

    def __init__(self, application: Gtk.Application, database, initial_root=None, reverse_relationships=None):
        super().__init__(application=application, title="Package Guard | Safe Removal")
        self.set_default_size(1120, 760)
        self.set_size_request(760, 560)
        self.set_resizable(True)
        self.database = database
        self.selected: set[str] = set()
        self.purge_list: set[str] = set()
        self._export_formats: set[str] = set()
        self.plan_protected: set[str] = set()
        self.plan = None
        self.simulation = None
        self._pending_delete_actions: list[str] = []
        self._script_save_dialog = None
        self.current = (initial_root or choose_initial_root(database) or "")
        self.graph_roots: set[str] = {self.current} if self.current else set()
        self.view_mode = "simple"
        self.full = False
        self.show_libraries = False
        self.hide_protected = False
        self.search = ""
        self.zoom = 1.0
        self.nodes: set[str] = set()
        self.edges = []
        self._node_order: list[str] = []
        self._displayed_nodes: set[str] = set()
        self._displayed_edges: list = []
        self._layout_node_states: dict[str, str] = {}
        self._display_limit = self.GRAPH_BATCH_SIZE
        self.positions: dict[str, tuple[float, float]] = {}
        self._display_positions: dict[str, tuple[float, float]] = {}
        self._render_scale = 1.0
        self._loading = False
        self._busy = False
        self._generation = 0
        self._drag_origin = None
        self._image_path = Path(tempfile.gettempdir()) / f"package-guard-network-{os.getpid()}.png"
        self._last_svg = ""
        self._base_image_size = (1050, 740)
        self._filtered_names: list[str] = []
        self._list_generation = 0
        self._list_render_index = 0
        self._list_page_limit = 100
        self._list_batch_size = 25
        self._search_source_id = 0
        self._refresh_source_id = 0
        self._network_cache: dict[tuple, tuple[set[str], list]] = {}
        state_home = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state"))
        self._history_path = state_home / "package-guard" / "dependency-history.jsonl"
        self._show_edges = True
        # The GUI mode opens directly in the visual dependency-network workspace.
        # Simple Mode is a separate terminal-only application.
        self._simple_purge_view = False
        self._max_full_nodes = 0  # 0 means unlimited; a positive value is a user-selected cap.
        self._graph_cancel_event = None
        self._reverse_relationships: dict[str, list] = {}
        self._preview_plan_key = None
        self._preview_plan = None
        if reverse_relationships is None:
            self._reindex_database()
        else:
            self._reverse_relationships = reverse_relationships
            self._preview_plan_key = None
            self._preview_plan = None
        self._left_saved_position = 250

        self._build_ui()
        self._apply_theme()
        self._update_purge_list_view()
        self._set_simple_summary(
            "Enter package names and press Enter, or use Upload Purge to import a TXT list.\n"
            "TXT format: one package per line or comma-separated names.\n\n"
            "Upload Whitelist protects packages from removal. Press Delete to build the exact package-manager removal plan. "
            "Review the command, confirm it, and enter your administrator password to apply it."
        )
        if not self._simple_purge_view:
            self._populate_list()
            GLib.timeout_add(220, self._start_refresh)
        if not self.database.packages:
            self.status_label.set_text("No installed packages were found in the detected package database.")

    def _reindex_database(self):
        reverse = {}
        for relation in self.database.relationships:
            reverse.setdefault(relation.target, []).append(relation)
        for relations in reverse.values():
            relations.sort(key=lambda rel: (rel.kind, rel.source))
        self._reverse_relationships = reverse
        self._preview_plan_key = None
        self._preview_plan = None

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=9)
        outer.add_css_class("pg-root")
        outer.set_margin_top(13)
        outer.set_margin_bottom(12)
        outer.set_margin_start(14)
        outer.set_margin_end(14)
        self.set_child(outer)

        header = Gtk.Box(spacing=12)
        header.add_css_class("pg-header-card")
        logo = Gtk.Label(label="PG")
        logo.add_css_class("brand-mark")
        header.append(logo)
        title_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
        title = Gtk.Label(label="Package Guard")
        title.add_css_class("title-2")
        title.set_xalign(0)
        subtitle = Gtk.Label(label="Review package removal before applying changes")
        subtitle.add_css_class("dim-label")
        subtitle.set_xalign(0)
        title_box.append(title)
        title_box.append(subtitle)
        title_box.set_hexpand(True)
        header.append(title_box)
        self.info_button = Gtk.Button(label="i")
        self.info_button.add_css_class("pg-help-button")
        self.info_button.set_tooltip_text("Explain package colors, dependency links, and removal checks")
        self.info_button.connect("clicked", self._show_info)
        header.append(self.info_button)
        self.left_visibility_button = Gtk.Button(label="Hide package list")
        self.left_visibility_button.connect("clicked", self._toggle_left_panel)
        header.append(self.left_visibility_button)
        self.import_purge_button = Gtk.Button(label="Upload Purge")
        self.import_purge_button.connect("clicked", self._import_purge_list)
        header.append(self.import_purge_button)
        self.whitelist_button = Gtk.Button(label="Upload Whitelist")
        self.whitelist_button.connect("clicked", self._load_whitelist)
        header.append(self.whitelist_button)

        self.map_toggle = Gtk.Button(label="Hide dependency tree")
        self.map_toggle.set_tooltip_text(
            "Hide or show the dependency network in this window."
        )
        self.map_toggle.connect("clicked", self._toggle_dependency_tree)
        header.append(self.map_toggle)

        self.mode_select = Gtk.ComboBoxText()
        self.mode_select.append("simple", "Simple View")
        self.mode_select.append("full", "Full View")
        self.mode_select.set_active_id("simple")
        self.mode_select.set_tooltip_text(
            "Simple: selected package(s) and their direct dependencies only. "
            "Full: recursively expands the connected dependency network in both directions."
        )
        self.mode_select.connect("changed", self._mode_changed)
        self.full_limit_box = Gtk.Box(spacing=4)
        self.full_limit_label = Gtk.Label(label="Max packages (0 = all)")
        self.full_limit_box.append(self.full_limit_label)
        self.full_limit_spin = Gtk.SpinButton.new_with_range(0, 1000000, 100)
        self.full_limit_spin.set_digits(0)
        self.full_limit_spin.set_value(0)
        self.full_limit_spin.set_tooltip_text("Optional Full View node cap. Zero means no cap.")
        self.full_limit_spin.connect("value-changed", self._max_full_nodes_changed)
        self.full_limit_box.append(self.full_limit_spin)
        self.full_limit_box.set_visible(False)

        self.export_button = Gtk.Button(label="Export")
        self.export_button.set_sensitive(True)
        self.export_button.set_tooltip_text("Export the current review as TXT, or export the dependency map in TXT, SVG, or MD.")
        self.export_button.connect("clicked", self._export)
        outer.append(header)

        self.system_bar = Gtk.Box(spacing=8)
        self.system_bar.add_css_class("info-strip")
        system_label = Gtk.Label(label=f"{manager_label(self.database.manager)} package database  ·  {len(self.database.packages):,} installed packages")
        system_label.set_xalign(0)
        self.system_bar.append(system_label)
        outer.append(self.system_bar)

        relation_bar = Gtk.Box(spacing=10)
        self.relation_bar = relation_bar
        relation_bar.add_css_class("relation-strip")
        self.relation_checks: dict[str, Gtk.CheckButton] = {}
        defaults = {"Depends", "Pre-Depends"}
        relation_css = {
            "Depends": "relation-depends",
            "Pre-Depends": "relation-predepends",
            "Requires": "relation-depends",
            "Recommends": "relation-recommends",
            "Suggests": "relation-suggests",
            "Provides": "relation-provides",
        }
        available_kinds = {relation.kind for relation in self.database.relationships}
        display_available = set(available_kinds)
        if "Requires" in display_available:
            display_available.add("Depends")
        for kind in RELATION_KINDS:
            check = Gtk.CheckButton(label=kind)
            check.set_active(kind in defaults and kind in display_available)
            check.set_sensitive(kind in display_available)
            check.add_css_class(relation_css[kind])
            check.connect("toggled", self._refresh)
            self.relation_checks[kind] = check
            relation_bar.append(check)
        self.usage_check = Gtk.CheckButton(label="Usage")
        self.usage_check.set_sensitive(False)
        self.usage_check.set_tooltip_text(
            "Runtime file/library usage is not recorded by the installed package database."
        )
        relation_bar.append(self.usage_check)
        self.show_edges_check = Gtk.CheckButton(label="Show arrows")
        self.show_edges_check.set_active(True)
        self.show_edges_check.connect("toggled", self._edges_toggled)
        relation_bar.append(self.show_edges_check)
        relation_bar.append(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL))
        self.zoom_out_button = Gtk.Button(label="−")
        self.zoom_out_button.set_tooltip_text("Zoom out")
        self.zoom_out_button.connect("clicked", lambda *_: self._zoom(0.82))
        relation_bar.append(self.zoom_out_button)
        self.zoom_in_button = Gtk.Button(label="+")
        self.zoom_in_button.set_tooltip_text("Zoom in")
        self.zoom_in_button.connect("clicked", lambda *_: self._zoom(1.22))
        relation_bar.append(self.zoom_in_button)
        relation_bar.append(self.mode_select)
        relation_bar.append(self.full_limit_box)
        relation_bar.append(self.export_button)
        outer.append(relation_bar)
        relation_bar.set_visible(True)
        self.left_visibility_button.set_visible(True)
        self.mode_select.set_visible(True)
        self.full_limit_box.set_visible(False)

        # Beginner terminal-style input. The prefix is fixed; only package names are accepted.
        terminal_title = Gtk.Label(label="Terminal View")
        terminal_title.add_css_class("heading")
        terminal_title.set_xalign(0)
        outer.append(terminal_title)
        command_bar = Gtk.Box(spacing=8)
        command_bar.add_css_class("info-strip")
        prefix = Gtk.Label(label="sudo apt purge" if self.database.manager == "apt" else f"sudo {dnf_command_name()} remove")
        prefix.add_css_class("command-prefix")
        command_bar.append(prefix)
        self.command_entry = Gtk.Entry()
        self.command_entry.set_hexpand(True)
        self.command_entry.set_placeholder_text("Enter package names only…")
        self.command_entry.set_tooltip_text("Enter one or more installed package names. This fixed command prefix is never executed as shell text.")
        self.command_entry.connect("activate", self._add_to_purge_list)
        self.command_entry.connect("changed", self._entry_changed)
        command_bar.append(self.command_entry)
        outer.append(command_bar)

        self.purge_list_label = Gtk.Label(label="Purge List: empty")
        self.purge_list_label.add_css_class("dim-label")
        self.purge_list_label.set_xalign(0)

        self.purge_list_frame = Gtk.Frame(label="Purge List")
        self.purge_list_frame.add_css_class("simple-card")
        self.purge_list_text = Gtk.Label(label="No packages added yet.")
        self.purge_list_text.set_xalign(0)
        self.purge_list_text.set_yalign(0)
        self.purge_list_text.set_wrap(True)
        self.purge_list_text.set_selectable(True)
        self.purge_list_text.set_margin_start(12)
        self.purge_list_text.set_margin_end(12)
        self.purge_list_text.set_margin_top(8)
        self.purge_list_text.set_margin_bottom(8)
        purge_list_scroll = Gtk.ScrolledWindow()
        purge_list_scroll.set_min_content_height(78)
        purge_list_scroll.set_max_content_height(130)
        purge_list_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        purge_list_scroll.set_child(self.purge_list_text)
        purge_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        purge_box.set_margin_start(10)
        purge_box.set_margin_end(10)
        purge_box.set_margin_top(8)
        purge_box.set_margin_bottom(8)
        purge_box.append(purge_list_scroll)
        purge_box.append(self.purge_list_label)
        self.purge_list_frame.set_child(purge_box)
        outer.append(self.purge_list_frame)
        self.purge_list_frame.set_visible(False)

        self.simple_summary_frame = Gtk.Frame(label="Safety review")
        self.simple_summary_frame.set_vexpand(True)
        self.simple_summary_frame.set_visible(False)
        self.simple_summary = Gtk.TextView()
        self.simple_summary.set_editable(False)
        self.simple_summary.set_cursor_visible(False)
        self.simple_summary.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.simple_summary.set_left_margin(12)
        self.simple_summary.set_right_margin(12)
        self.simple_summary.set_top_margin(10)
        self.simple_summary.set_bottom_margin(10)
        summary_scroll = Gtk.ScrolledWindow()
        summary_scroll.set_vexpand(True)
        summary_scroll.set_min_content_height(280)
        summary_scroll.set_child(self.simple_summary)
        self.simple_summary_frame.set_child(summary_scroll)
        outer.append(self.simple_summary_frame)

        # Resizable two-pane layout: installed packages on the left, dependency map on the right.
        body = Gtk.Paned.new(Gtk.Orientation.HORIZONTAL)
        self.body_paned = body
        body.set_vexpand(True)
        body.set_wide_handle(True)
        body.set_shrink_start_child(True)
        body.set_shrink_end_child(True)
        outer.append(body)
        body.set_visible(True)

        # Package list, selection checkboxes, and filters.
        self.left_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.left_panel.set_size_request(170, -1)
        left_title = Gtk.Label(label="Installed packages")
        left_title.add_css_class("heading")
        left_title.set_xalign(0)
        self.left_panel.append(left_title)
        self.search_entry = Gtk.SearchEntry()
        self.search_entry.set_placeholder_text("Search packages…")
        self.search_entry.connect("search-changed", self._search_changed)
        self.left_panel.append(self.search_entry)
        self.library_check = Gtk.CheckButton(label="Show libraries")
        self.library_check.connect("toggled", self._libraries_toggled)
        self.left_panel.append(self.library_check)
        self.hide_protected_check = Gtk.CheckButton(label="Hide protected packages")
        self.hide_protected_check.set_tooltip_text(
            "Hide protected packages from this list only. They remain visible in the dependency graph and safety checks."
        )
        self.hide_protected_check.connect("toggled", self._hide_protected_toggled)
        self.left_panel.append(self.hide_protected_check)
        self.package_count = Gtk.Label(label="")
        self.package_count.add_css_class("dim-label")
        self.package_count.set_xalign(0)
        self.left_panel.append(self.package_count)
        list_scroll = Gtk.ScrolledWindow()
        list_scroll.set_vexpand(True)
        list_scroll.set_min_content_width(170)
        self.package_list = Gtk.ListBox()
        self.package_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.package_list.add_css_class("package-list")
        self.package_list.connect("row-selected", self._row_selected)
        list_scroll.set_child(self.package_list)
        self.left_panel.append(list_scroll)
        self.load_more_button = Gtk.Button(label="Load 100 more packages")
        self.load_more_button.add_css_class("neutral-action")
        self.load_more_button.set_visible(False)
        self.load_more_button.connect("clicked", self._load_more_packages)
        self.left_panel.append(self.load_more_button)
        left_hint = Gtk.Label(label="Tick packages to include them in a removal review. Select a package name to inspect its dependency threads.")
        left_hint.set_wrap(True)
        left_hint.set_xalign(0)
        left_hint.add_css_class("dim-label")
        self.left_panel.append(left_hint)
        # Dependency graph: a bounded PNG preview produced by Pillow. The
        # full vector SVG is still available from Export.
        self.center_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.center_panel.set_hexpand(True)
        self.center_panel.set_vexpand(True)
        self.center_panel.set_size_request(560, -1)
        graph_title = Gtk.Label(label="Dependency network")
        graph_title.add_css_class("heading")
        graph_title.set_xalign(0)
        self.center_panel.append(graph_title)
        self.graph_status = Gtk.Label(label="Loading dependency network…")
        self.graph_status.set_xalign(0)
        self.graph_status.add_css_class("loading-label")
        self.center_panel.append(self.graph_status)

        self.graph_scroll = Gtk.ScrolledWindow()
        self.graph_scroll.set_hexpand(True)
        self.graph_scroll.set_vexpand(True)
        self.graph_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.graph_picture = Gtk.Picture()
        self.graph_picture.set_can_shrink(False)
        self.graph_picture.set_content_fit(Gtk.ContentFit.CONTAIN)
        self.graph_picture.set_hexpand(False)
        self.graph_picture.set_vexpand(False)
        self.graph_scroll.set_child(self.graph_picture)
        self.center_panel.append(self.graph_scroll)
        self.show_more_graph_button = Gtk.Button(label=f"Show next {self.GRAPH_BATCH_SIZE} packages")
        self.show_more_graph_button.add_css_class("neutral-action")
        self.show_more_graph_button.set_halign(Gtk.Align.CENTER)
        self.show_more_graph_button.set_visible(False)
        self.show_more_graph_button.connect("clicked", self._show_more_graph)
        self.center_panel.append(self.show_more_graph_button)

        click = Gtk.GestureClick.new()
        click.set_button(1)
        click.connect("pressed", self._graph_click)
        self.graph_picture.add_controller(click)
        context_click = Gtk.GestureClick.new()
        context_click.set_button(3)
        context_click.connect("pressed", self._graph_right_click)
        self.graph_picture.add_controller(context_click)
        drag = Gtk.GestureDrag.new()
        drag.connect("drag-begin", self._drag_begin)
        drag.connect("drag-update", self._drag_update)
        drag.connect("drag-end", self._drag_end)
        self.graph_picture.add_controller(drag)
        outer_scroll = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
        outer_scroll.connect("scroll", self._scroll_zoom)
        self.graph_picture.add_controller(outer_scroll)

        body.set_start_child(self.left_panel)
        body.set_end_child(self.center_panel)
        body.set_resize_start_child(False)
        body.set_resize_end_child(True)
        GLib.timeout_add(300, self._set_initial_pane_positions)

        legend = Gtk.Box(spacing=13)
        legend.add_css_class("legend-strip")
        for color, label in (
            ("#60A5FA", "Selected / group candidate"),
            ("#3DDC84", "Candidate"),
            ("#EB5757", "Shared / retained"),
            ("#87969B", "Manual / unrelated"),
            ("#F2C94C", "Whitelist / Essential"),
        ):
            item = Gtk.Box(spacing=4)
            dot = Gtk.Label(label="●")
            dot.add_css_class("legend-dot")
            dot.set_name("legend-" + color.lstrip("#"))
            item.append(dot)
            text = Gtk.Label(label=label)
            text.add_css_class("dim-label")
            item.append(text)
            legend.append(item)
        edge_items = (
            ("#35C6CE", "Depends", "edge-depends"),
            ("#F2C94C", "Pre-Depends", "edge-predepends"),
            ("#60A5FA", "Recommends", "edge-recommends"),
            ("#D7A0F7", "Suggests", "edge-suggests"),
            ("#3DDC84", "Provides", "edge-provides"),
        )
        for _color, label_text, css_class in edge_items:
            item = Gtk.Box(spacing=3)
            swatch = Gtk.Label(label="━━")
            swatch.add_css_class(css_class)
            item.append(swatch)
            label = Gtk.Label(label=label_text)
            label.add_css_class("dim-label")
            item.append(label)
            legend.append(item)
        outer.append(legend)

        footer = Gtk.Box(spacing=8)
        self.status_label = Gtk.Label(label="Select a package or tick packages for a removal review.")
        self.status_label.add_css_class("dim-label")
        self.status_label.set_xalign(0)
        self.status_label.set_hexpand(True)
        footer.append(self.status_label)
        self.purge_button = Gtk.Button(label="Delete")
        self.purge_button.add_css_class("destructive-action")
        self.purge_button.set_tooltip_text("Review the removal plan, then confirm before deletion.")
        self.purge_button.set_sensitive(True)
        self.purge_button.connect("clicked", self._command_review)
        footer.append(self.purge_button)
        outer.append(footer)

        self._show_placeholder("Select a package to inspect its dependency relationships")
        self._update_purge_list_label()

    def _show_info(self, *_args):
        dialog = Gtk.Dialog(title="Package Guard · Review guide", transient_for=self, modal=True)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        dialog.set_default_size(500, 420)
        content = dialog.get_content_area()
        content.set_spacing(10)
        content.set_margin_top(16)
        content.set_margin_bottom(16)
        content.set_margin_start(18)
        content.set_margin_end(18)

        sections = (
            ("Package colors", (
                ("Blue", "Selected packages or dependencies shared only inside this removal group. Treated as eligible like green."),
                ("Green", "An eligible removal candidate not required by a retained installed package."),
                ("Red", "A retained, protected, or externally required package. It is not eligible for removal."),
            )),
            ("Relationship colors", (
                ("Cyan · Depends", "A mandatory dependency."),
                ("Amber · Pre-Depends", "A mandatory dependency that must be configured earlier."),
                ("Blue · Recommends", "An optional recommendation. It is not automatically removed."),
                ("Lavender · Suggests", "An optional suggestion. It is not automatically removed."),
                ("Green · Provides", "A package capability/provider relationship."),
            )),
        )
        for heading, rows in sections:
            title = Gtk.Label(label=heading)
            title.add_css_class("pg-section-title")
            title.set_xalign(0)
            content.append(title)
            for name, description in rows:
                line = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                key = Gtk.Label(label=name)
                key.set_xalign(0)
                key.add_css_class("heading")
                detail = Gtk.Label(label=description)
                detail.set_xalign(0)
                detail.set_wrap(True)
                detail.add_css_class("dim-label")
                line.append(key)
                line.append(detail)
                content.append(line)
        note = Gtk.Label(label="Simple View shows the selected package and its direct dependencies. Full View expands the connected dependency network recursively. Both are display filters only: Package Guard analyzes the complete installed package database and reverse dependencies before preparing a removal transaction.")
        note.set_xalign(0)
        note.set_wrap(True)
        note.add_css_class("dim-label")
        content.append(note)
        dialog.connect("response", lambda window, _response: window.destroy())
        dialog.present()

    def _update_purge_list_label(self):
        names = sorted(self.purge_list)
        preview = ", ".join(names[:4])
        if len(names) > 4:
            preview += f", +{len(names) - 4} more"
        self.purge_list_label.set_text(
            f"Purge list: {len(names)}" + (f" · {preview}" if preview else " · empty")
        )
        if hasattr(self, "purge_list_text"):
            self._update_purge_list_view()

    def _update_purge_list_view(self):
        names = sorted(self.purge_list)
        if not names:
            text = "No packages in the list. Enter package names above or use Upload Purge."
        else:
            text = "\n".join(names)
        if hasattr(self, "purge_list_text"):
            self.purge_list_text.set_text(text)

    def _invalidate_review(self):
        """Discard any review whose package list or protection state may have changed."""
        self.plan = None
        self.simulation = None
        self._preview_plan_key = None
        self._preview_plan = None
        if hasattr(self, "purge_button"):
            self.purge_button.set_sensitive(not self._busy)

    def _entry_changed(self, _entry):
        if self.plan is not None or self.simulation is not None:
            self._invalidate_review()
            self.status_label.set_text(
                "The package input changed. Review the Purge List again before confirming."
            )

    def _parse_entry_names(self):
        raw = self.command_entry.get_text().strip()
        return [part for part in re.split(r"[\s,]+", raw) if part]

    def _add_to_purge_list(self, *_args):
        raw_names = self._parse_entry_names()
        if not raw_names:
            self.status_label.set_text("Enter package names, then press Enter to add them to the Purge list.")
            return
        invalid = [name for name in raw_names if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+.:_-]*", name)]
        resolved: set[str] = set()
        unknown: list[str] = []
        for token in raw_names:
            if token in invalid:
                continue
            try:
                resolved.update(resolve_installed_names(self.database, {token}))
            except ValueError:
                unknown.append(token)
        whitelist_conflicts = [name for name in resolved if self.database.packages[name].custom_protected]
        protected = [name for name in resolved if self.database.packages[name].protected and name not in whitelist_conflicts]
        accepted = resolved - set(protected) - set(whitelist_conflicts)
        before = len(self.purge_list)
        self.purge_list.update(accepted)
        self.purge_list.difference_update(whitelist_conflicts)
        self.selected = set(self.purge_list)
        self.graph_roots = set(self.selected) if self.selected else ({self.current} if self.current else set())
        self._invalidate_review()
        self.command_entry.set_text("")
        self._update_purge_list_label()
        self.export_button.set_sensitive(True)
        added = len(self.purge_list) - before
        notes = []
        if invalid: notes.append(f"{len(invalid)} invalid skipped")
        if unknown: notes.append(f"{len(unknown)} not installed skipped")
        if protected: notes.append(f"{len(protected)} Core/Essential skipped")
        if whitelist_conflicts: notes.append(f"{len(whitelist_conflicts)} whitelist conflicts excluded")
        self.status_label.set_text(
            f"Added {max(0, added)} package(s); {len(self.purge_list)} unique in Purge List. "
            + (" · ".join(notes) if notes else "")
        )
        if self._simple_purge_view and not self.plan:
            self._set_simple_summary(
                "Purge List ready. Press Delete to review dependencies and the exact removal command.\n\n"
                "Packages:\n" + ("\n".join(sorted(self.purge_list)) or "None")
                + "\n\nNo packages have been changed."
            )







    def _import_purge_list(self, *_args):
        dialog = Gtk.FileChooserNative.new(
            "Import Purge List", self, Gtk.FileChooserAction.OPEN, "Import", "Cancel"
        )
        filt = Gtk.FileFilter()
        filt.set_name("Text files")
        filt.add_pattern("*.txt")
        dialog.add_filter(filt)
        all_files = Gtk.FileFilter()
        all_files.set_name("All files")
        all_files.add_pattern("*")
        dialog.add_filter(all_files)
        dialog.connect("response", self._purge_list_import_response)
        dialog.show()

    def _purge_list_import_response(self, dialog, response):
        if response != Gtk.ResponseType.ACCEPT:
            dialog.destroy()
            return
        chosen = dialog.get_file()
        source = Path(chosen.get_path()) if chosen and chosen.get_path() else None
        dialog.destroy()
        if source is None:
            return
        try:
            imported_result = parse_purge_list_text(
                source.read_text(encoding="utf-8", errors="replace"), self.database
            )
        except OSError as exc:
            self.status_label.set_text(f"Could not read Purge List: {exc}")
            return
        imported = imported_result.accepted | set(imported_result.unknown) | set(imported_result.whitelist_conflicts) | set(imported_result.protected)
        invalid = imported_result.invalid
        unknown = imported_result.unknown
        whitelist_conflicts = imported_result.whitelist_conflicts
        protected = imported_result.protected
        accepted = imported_result.accepted
        before = len(self.purge_list)
        self.purge_list.update(accepted)
        # A whitelist always wins, even if it was imported after this file.
        self.purge_list.difference_update(whitelist_conflicts)
        self.selected = set(self.purge_list)
        self.graph_roots = set(self.selected) if self.selected else ({self.current} if self.current else set())
        self._invalidate_review()
        self._update_purge_list_label()
        added = len(self.purge_list) - before
        parts = [f"Imported {len(imported)} name(s); added {max(0, added)} new package(s)."]
        if whitelist_conflicts:
            parts.append("Excluded by whitelist: " + ", ".join(whitelist_conflicts))
        if protected:
            parts.append("Excluded as Essential/Core protected: " + ", ".join(protected))
        if unknown:
            parts.append("Not installed: " + ", ".join(unknown))
        if invalid:
            parts.append(f"Ignored {len(invalid)} invalid name(s).")
        self.status_label.set_text(" ".join(parts))
        if self._simple_purge_view:
            self._set_simple_summary(
                "Purge List imported. Review the complete list before any package is changed.\n\n"
                + "Packages in the list:\n" + ("\n".join(sorted(self.purge_list)) or "None")
            )
        else:
            self._populate_list()
            self._start_refresh()


    def _set_initial_pane_positions(self):
        if self.body_paned.get_width() > 0:
            total = self.body_paned.get_width()
            self.body_paned.set_position(max(180, min(270, int(total * 0.19))))
        return GLib.SOURCE_REMOVE

    def _toggle_left_panel(self, *_args):
        visible = self.left_panel.get_visible()
        if visible:
            position = self.body_paned.get_position()
            if position > 0:
                self._left_saved_position = position
            self.left_panel.set_visible(False)
            self.left_visibility_button.set_label("Show package list")
        else:
            self.left_panel.set_visible(True)
            self.left_visibility_button.set_label("Hide package list")
            GLib.idle_add(self.body_paned.set_position,
                          max(180, self._left_saved_position or 250))

    def _apply_theme(self):
        self._css_provider = install_theme(Gtk, Gdk)

    def _is_library(self, name: str) -> bool:
        return is_library_package(self.database.packages[name])

    def _populate_list(self):
        """Filter cheaply, then create only a small visible page of GTK rows."""
        self._list_generation += 1
        generation = self._list_generation
        child = self.package_list.get_first_child()
        while child:
            following = child.get_next_sibling()
            self.package_list.remove(child)
            child = following

        visible = []
        for name, pkg in self.database.packages.items():
            if not self.show_libraries and self._is_library(name):
                continue
            if self.hide_protected and pkg.protected:
                continue
            if self.search and self.search not in name.lower() and self.search not in pkg.description.lower():
                continue
            visible.append(name)
        self._filtered_names = sorted(visible)
        self._list_render_index = 0
        self._list_page_limit = min(100, len(self._filtered_names))
        self.load_more_button.set_visible(False)
        self.load_more_button.set_sensitive(True)
        self.package_count.set_text(
            f"{len(self._filtered_names):,} matches · {len(self.selected)} selected"
        )
        GLib.idle_add(self._append_list_batch, generation)

    def _make_package_row(self, name: str):
        pkg = self.database.packages[name]
        row = Gtk.ListBoxRow()
        row.set_name(name)
        row_box = Gtk.Box(spacing=7)
        check = Gtk.CheckButton()
        check.set_active(name in self.selected)
        check.set_sensitive(not pkg.protected)
        check.set_tooltip_text(
            "Protected packages cannot be selected for removal." if pkg.protected
            else "Select this package for removal review."
        )
        check.connect("toggled", self._selection_toggled, name)
        row_box.append(check)
        inspect = Gtk.Button(label=name)
        inspect.set_hexpand(True)
        inspect.set_halign(Gtk.Align.FILL)
        inspect.set_has_frame(False)
        inspect.add_css_class("package-name-button")
        inspect.connect("clicked", self._inspect_package, name)
        row_box.append(inspect)
        if pkg.protected:
            mark = "CORE" if pkg.core else ("WL" if pkg.custom_protected else "ESSENTIAL")
            badge = Gtk.Label(label=mark)
            badge.add_css_class("protected-mark")
            row_box.append(badge)
        row.set_child(row_box)
        return row

    def _append_list_batch(self, generation):
        if generation != self._list_generation:
            return GLib.SOURCE_REMOVE
        stop = min(self._list_render_index + self._list_batch_size,
                   self._list_page_limit, len(self._filtered_names))
        while self._list_render_index < stop:
            name = self._filtered_names[self._list_render_index]
            self.package_list.append(self._make_package_row(name))
            self._list_render_index += 1
        if self._list_render_index < self._list_page_limit:
            GLib.timeout_add(10, self._append_list_batch, generation)
            return GLib.SOURCE_REMOVE
        remaining = len(self._filtered_names) - self._list_render_index
        self.load_more_button.set_label(f"Load 100 more · {remaining:,} remaining")
        self.load_more_button.set_visible(remaining > 0)
        self.package_count.set_text(
            f"{len(self._filtered_names):,} matches · showing {self._list_render_index:,} · {len(self.selected)} selected"
        )
        return GLib.SOURCE_REMOVE

    def _load_more_packages(self, *_args):
        if self._list_render_index >= len(self._filtered_names):
            self.load_more_button.set_visible(False)
            return
        self._list_page_limit = min(len(self._filtered_names), self._list_page_limit + 100)
        self.load_more_button.set_sensitive(False)
        self.load_more_button.set_label("Loading packages…")
        GLib.idle_add(self._append_more_list_batch, self._list_generation)

    def _append_more_list_batch(self, generation):
        if generation != self._list_generation:
            return GLib.SOURCE_REMOVE
        stop = min(self._list_render_index + self._list_batch_size,
                   self._list_page_limit, len(self._filtered_names))
        while self._list_render_index < stop:
            name = self._filtered_names[self._list_render_index]
            self.package_list.append(self._make_package_row(name))
            self._list_render_index += 1
        if self._list_render_index < self._list_page_limit:
            GLib.timeout_add(10, self._append_more_list_batch, generation)
            return GLib.SOURCE_REMOVE
        remaining = len(self._filtered_names) - self._list_render_index
        self.load_more_button.set_label(f"Load 100 more · {remaining:,} remaining")
        self.load_more_button.set_sensitive(True)
        self.load_more_button.set_visible(remaining > 0)
        self.package_count.set_text(
            f"{len(self._filtered_names):,} matches · showing {self._list_render_index:,} · {len(self.selected)} selected"
        )
        return GLib.SOURCE_REMOVE

    def _selection_toggled(self, check: Gtk.CheckButton, name: str):
        if name not in self.database.packages:
            return
        # Keep package exploration independent from the multi-package removal
        # selection. Checking a row also makes that package the graph focus.
        if check.get_active():
            self.current = name
        pkg = self.database.packages[name]
        if pkg.protected:
            check.set_active(False)
            return
        if check.get_active():
            self.selected.add(name)
        else:
            self.selected.discard(name)
        self.purge_list = set(self.selected)
        self._update_purge_list_label()
        self.plan_protected.clear()
        self.graph_roots = set(self.selected) if self.selected else ({self.current} if self.current else set())
        self._invalidate_review()
        self.package_count.set_text(
            f"{len(self._filtered_names):,} matches · {len(self.selected)} selected"
        )
        self._start_refresh()

    def _inspect_package(self, _button, name: str):
        self.current = name
        self.graph_roots = {name}
        # Always redraw, even while other packages remain checked for removal.
        self._start_refresh()

    def _row_selected(self, _box, row):
        if row is None:
            return
        name = row.get_name()
        if name:
            self._inspect_package(None, name)

    def _search_changed(self, entry):
        self.search = entry.get_text().strip().lower()
        if self._search_source_id:
            GLib.source_remove(self._search_source_id)
        self._search_source_id = GLib.timeout_add(240, self._apply_search_filter)

    def _apply_search_filter(self):
        self._search_source_id = 0
        exact = self.database.packages.get(self.search) if self.search else None
        if exact:
            if self._is_library(exact.name) and not self.show_libraries:
                self.show_libraries = True
                self.library_check.set_active(True)
            if self.hide_protected and exact.protected:
                self.hide_protected = False
                self.hide_protected_check.set_active(False)
        self._populate_list()
        if exact:
            self.current = exact.name
            self.graph_roots = {exact.name}
            self._start_refresh()
        return GLib.SOURCE_REMOVE

    def _libraries_toggled(self, check):
        self.show_libraries = check.get_active()
        self._populate_list()

    def _hide_protected_toggled(self, check):
        self.hide_protected = check.get_active()
        self._populate_list()

    def _roots_for_graph(self) -> set[str]:
        # Graph focus is independent of the checked removal list. Checking rows
        # displays all checked roots; searching/clicking a package focuses it.
        valid = set(self.graph_roots) & self.database.installed_names()
        if valid:
            return valid
        return {self.current} if self.current in self.database.packages else set()

    def _command_review(self, *_args):
        # Accept names already accumulated in the purge list plus any names
        # still present in the entry. Deduplicate before analysis.
        names = set(self.purge_list)
        if not self._simple_purge_view:
            names.update(self.selected)
        pending = self._parse_entry_names()
        if not names and not pending:
            self.status_label.set_text("Add one or more package names to the Purge list first.")
            return
        invalid = [name for name in pending if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+.:_-]*", name)]
        unknown: list[str] = []
        for token in pending:
            if token in invalid:
                continue
            try:
                names.update(resolve_installed_names(self.database, {token}))
            except ValueError:
                unknown.append(token)
        whitelist_conflicts = [name for name in names if self.database.packages[name].custom_protected]
        names.difference_update(whitelist_conflicts)
        protected = [name for name in names if self.database.packages[name].protected]
        skipped_count = len(invalid) + len(unknown) + len(protected) + len(whitelist_conflicts)
        names.difference_update(protected)
        if skipped_count:
            self.status_label.set_text(
                f"Skipped {skipped_count} invalid, unknown, protected, or whitelisted entry/entries. "
                "Continuing with the remaining valid packages."
            )
        if whitelist_conflicts:
            self.status_label.set_text("Excluded whitelist package(s) from purge list: " + ", ".join(whitelist_conflicts))
        self.purge_list = set(names)
        self.selected = set(names)
        self._update_purge_list_label()
        if not names:
            self._set_simple_summary("Nothing to purge: every requested package was excluded by the whitelist.")
            self.status_label.set_text("No eligible packages remain in the Purge list.")
            return
        self.graph_roots = set(names)
        self.current = sorted(names)[0]
        self.plan_protected.clear()
        self._invalidate_review()
        if self._simple_purge_view:
            self._set_simple_summary(
                "Preparing a read-only package removal review. No packages have been changed."
            )
        if not self._simple_purge_view:
            self._populate_list()
            self._start_refresh()
        # Ask what the user wants before starting any package-manager review.
        self._choose_delete_action()

    def _set_simple_summary(self, message: str):
        self.simple_summary.get_buffer().set_text(message)

    def _show_simple_analysis(self, plan, simulation, error: str | None):
        buffer = self.simple_summary.get_buffer()
        for name, color, weight in (
            ("heading", "#35C6CE", 700),
            ("selected", "#60A5FA", 700),
            ("candidate", "#3DDC84", 600),
            ("shared", "#EB5757", 600),
            ("protected", "#F2C94C", 600),
            ("manual", "#35C6CE", 600),
            ("warning", "#F2C94C", 600),
            ("normal", "#F1F5F5", 400),
        ):
            if buffer.get_tag_table().lookup(name) is None:
                buffer.create_tag(name, foreground=color, weight=weight)
        buffer.set_text("")
        end = buffer.get_end_iter()
        for text, style in build_simple_review_sections(plan, simulation, error, manager_label(self.database.manager)):
            line = text + "\n"
            if style:
                buffer.insert_with_tags_by_name(end, line, style)
            else:
                buffer.insert(end, line)

    def _show_simple_result(self, requested, installed_after, error=None):
        buffer = self.simple_summary.get_buffer()
        buffer.set_text("")
        end = buffer.get_end_iter()
        for text, style in build_result_report(requested, installed_after, error):
            line = text + "\n"
            if style:
                buffer.insert_with_tags_by_name(end, line, style)
            else:
                buffer.insert(end, line)

    def _toggle_dependency_tree(self, *_args):
        # The optional dependency tree replaces the simple report in this same window.
        advanced = self._simple_purge_view
        simple = not advanced
        self._simple_purge_view = simple
        self.map_toggle.set_label("Hide dependency tree" if advanced else "See dependency tree")
        self.relation_bar.set_visible(advanced)
        self.body_paned.set_visible(advanced)
        self.left_visibility_button.set_visible(advanced)
        self.mode_select.set_visible(advanced)
        self.full_limit_box.set_visible(advanced and self.full)
        self.simple_summary_frame.set_visible(simple)
        self.purge_list_frame.set_visible(simple)
        if advanced:
            self._populate_list()
            GLib.timeout_add(220, self._set_initial_pane_positions)
            if self.current:
                self._start_refresh()
        else:
            # Hiding the graph also stops obsolete graph work.
            self._generation += 1
            if self._graph_cancel_event is not None:
                self._graph_cancel_event.set()
            if self._refresh_source_id:
                GLib.source_remove(self._refresh_source_id)
                self._refresh_source_id = 0
            self._loading = False
        self.status_label.set_text(
            "Dependency tree shown. The safety review still checks the full package database."
            if advanced else
            "Simple removal view. Add packages or upload a Purge list, then press Delete."
        )

    def _edges_toggled(self, check):
        self._show_edges = check.get_active()
        self._start_refresh(reset_display=False)


    def _record_dependency_history(self, roots, nodes, edges, kinds, full):
        """Append discoveries for later reference; never use stale history for safety."""
        try:
            self._history_path.parent.mkdir(parents=True, exist_ok=True)
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "roots": sorted(roots), "packages": sorted(nodes),
                "relationships": [[e.source, e.kind, e.target] for e in edges],
                "filters": sorted(kinds), "view_mode": str(full), "full_tree": str(full) == "full",
            }
            fingerprint_payload = {key: value for key, value in record.items() if key != "timestamp"}
            record["fingerprint"] = hashlib.sha256(
                json.dumps(fingerprint_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            with self._history_path.open("a+", encoding="utf-8") as stream:
                stream.seek(0, os.SEEK_END)
                end = stream.tell()
                if end:
                    stream.seek(max(0, end - 8192))
                    tail = stream.read()
                    last = next((line for line in reversed(tail.splitlines()) if line.strip()), "")
                    try:
                        if json.loads(last).get("fingerprint") == record["fingerprint"]:
                            return
                    except (json.JSONDecodeError, AttributeError):
                        pass
                stream.seek(0, os.SEEK_END)
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            # History is convenience only and must never block analysis.
            pass

    # -------------------------------------------------------------- graph
    def _selected_kinds(self) -> set[str]:
        return {kind for kind, check in self.relation_checks.items() if check.get_active()}

    def _refresh(self, *_args):
        self._start_refresh()

    def _mode_changed(self, control):
        selected = control.get_active_id() or "simple"
        self.view_mode = selected if selected in {"simple", "full"} else "simple"
        self.full = self.view_mode == "full"
        self.full_limit_box.set_visible(self.full and not self._simple_purge_view)
        self._start_refresh()

    def _max_full_nodes_changed(self, _spin):
        if self.full:
            self._start_refresh()

    def _start_refresh(self, reset_display: bool = True):
        roots = self._roots_for_graph()
        if not roots:
            self._generation += 1
            if self._graph_cancel_event is not None:
                self._graph_cancel_event.set()
            if self._refresh_source_id:
                GLib.source_remove(self._refresh_source_id)
                self._refresh_source_id = 0
            self._show_placeholder("Select a package to view its dependency network")
            return
        self._generation += 1
        generation = self._generation
        if reset_display:
            self._display_limit = self.GRAPH_BATCH_SIZE
        if self._refresh_source_id:
            GLib.source_remove(self._refresh_source_id)
            self._refresh_source_id = 0
        self._loading = True
        self.show_more_graph_button.set_sensitive(False)
        self.graph_status.set_text("Loading dependency network…")
        self.graph_status.set_visible(True)
        self.status_label.set_text("Preparing dependency threads…")
        self.export_button.set_sensitive(False)
        if self._graph_cancel_event is not None:
            self._graph_cancel_event.set()
        cancel_event = threading.Event()
        self._graph_cancel_event = cancel_event
        max_nodes = self.full_limit_spin.get_value_as_int() if self.full else 0
        request = (
            generation, set(roots), set(self._selected_kinds()), self.view_mode,
            set(self.plan_protected), self.database, self.zoom,
            self._display_limit, (max_nodes or None),
        0, cancel_event,
        )
        # A short debounce merges rapid checkbox/search changes into one graph build.
        self._refresh_source_id = GLib.timeout_add(150, self._launch_refresh, request)

    def _launch_refresh(self, request):
        generation, roots, kinds, mode, manual, database, zoom, display_limit, node_cap, color_filter, cancel_event = request
        full = mode == "full"
        self._refresh_source_id = 0
        if generation != self._generation:
            return GLib.SOURCE_REMOVE
        # Simple View shows direct dependencies only. Full View traverses all
        # connected relationships; no cap is applied unless the user sets one.
        limit = node_cap if full else None
        cache_key = (id(database), frozenset(roots), frozenset(kinds), mode, limit)

        def worker():
            try:
                cached = self._network_cache.get(cache_key)
                if cached is None:
                    preview_batches = {0}
                    def progress(found, scanned, snapshot):
                        nonlocal preview_batches
                        if cancel_event.is_set():
                            return
                        GLib.idle_add(self._graph_progress, generation, found, scanned)
                        # Show an early graph batch while the rest of the tree
                        # is still being discovered, then replace it with final.
                        batch = 1 if found >= 50 else 0
                        if batch and batch not in preview_batches:
                            preview_batches.add(batch)
                            preview_edges = [
                                rel for rel in database.relationships
                                if rel.kind in kinds and rel.source in snapshot and rel.target in snapshot
                            ]
                            preview_positions, preview_width, preview_height = self._layout_nodes(
                                database, snapshot, roots, manual, *self._base_image_size
                            )
                            preview_png = render_png(
                                database, snapshot, preview_edges, preview_positions,
                                roots=roots, plan_protected=manual, max_width=1700,
                                max_height=1200, zoom=zoom,
                            )
                            preview_scale = min(
                                max(0.45, min(zoom, 2.0)),
                                1700 / preview_width, 1200 / preview_height,
                            )
                            preview_scale = max(0.12, preview_scale)
                            GLib.idle_add(
                                self._show_graph_batch, generation, snapshot,
                                preview_positions, preview_scale, preview_width,
                                preview_height, preview_png,
                            )
                    node_order = []
                    nodes, edges = expand_network(
                        database, roots, kinds, full=full, limit=limit,
                        progress=progress, cancelled=cancel_event.is_set,
                        node_order=node_order, mode=mode,
                    )
                    if cancel_event.is_set() or generation != self._generation:
                        return
                    self._network_cache[cache_key] = (set(nodes), list(edges), list(node_order))
                    if len(self._network_cache) > 10:
                        self._network_cache.pop(next(iter(self._network_cache)))
                    node_order = list(node_order)
                else:
                    nodes, edges = set(cached[0]), list(cached[1])
                    node_order = list(cached[2]) if len(cached) > 2 else sorted(nodes)
                if cancel_event.is_set() or generation != self._generation:
                    return
                truncated = False
                if full and limit is not None and len(nodes) >= limit:
                    truncated = any(
                        rel.kind in kinds and rel.source in database.packages and rel.target in database.packages
                        and ((rel.source in nodes) != (rel.target in nodes))
                        for rel in database.relationships
                    )
                display_order = node_order[:display_limit]
                if color_filter:
                    states = classify_nodes(database, set(nodes), roots, manual)
                    allowed = {
                        1: {"selected"},
                        2: {"candidate", "group_candidate"},
                        3: {"shared"},
                        4: {"protected"},
                        5: {"manual", "unrelated", "optional"},
                    }.get(color_filter, set())
                    display_order = [name for name in display_order if states.get(name, "unrelated") in allowed]
                display_nodes = set(display_order)
                display_edges = ([edge for edge in edges
                                  if edge.source in display_nodes and edge.target in display_nodes]
                                 if self._show_edges else [])
                positions, width, height = self._layout_nodes(
                    database, display_nodes, roots, manual, *self._base_image_size
                )
                if cancel_event.is_set() or generation != self._generation:
                    return
                png = render_png(
                    database, display_nodes, display_edges, positions, roots=roots,
                    plan_protected=manual, zoom=zoom,
                )
                scale = min(max(0.45, min(zoom, 2.0)), 2800 / width, 1900 / height)
                scale = max(0.12, scale)
                image_width = max(1, int(width * scale))
                image_height = max(1, int(height * scale))
                GLib.idle_add(
                    self._refresh_done, generation, nodes, edges, node_order,
                    display_nodes, display_edges, positions, width, height,
                    image_width, image_height, scale, png, truncated, None,
                )
            except Exception as exc:
                if not cancel_event.is_set():
                    GLib.idle_add(
                        self._refresh_done, generation, set(), [], [], set(), [], {},
                        0, 0, 0, 0, 1.0, b"", False, str(exc)
                    )

        threading.Thread(target=worker, daemon=True).start()
        return GLib.SOURCE_REMOVE

    def _show_graph_batch(self, generation, nodes, positions, scale,
                          width, height, png):
        if generation != self._generation or not self._loading:
            return GLib.SOURCE_REMOVE
        self._render_scale = scale
        self._display_positions = {
            name: (x * scale, y * scale) for name, (x, y) in positions.items()
        }
        image_width = max(1, int(width * scale))
        image_height = max(1, int(height * scale))
        self._write_graph_image(png, image_width, image_height)
        self.graph_status.set_text(
            f"Loading dependency network… showing first {len(nodes):,} packages"
        )
        return GLib.SOURCE_REMOVE

    def _graph_progress(self, generation, found, scanned):
        if generation == self._generation and self._loading:
            self.graph_status.set_text(
                f"Loading dependency network… {found:,} packages discovered"
            )
            self.status_label.set_text(
                f"Scanning dependency relationships… {scanned:,} packages checked"
            )
        return GLib.SOURCE_REMOVE

    def _layout_nodes(self, database, nodes, roots, plan_protected, width_hint, height_hint):
        """Use PNN's four status columns instead of a depth-only tree layout."""
        if not nodes:
            return {}, 900, 650

        states = classify_nodes(database, nodes, roots, plan_protected)
        # Built on the graph worker and consumed by context menus on GTK's main thread.
        self._layout_node_states = states
        groups = {"selected": [], "candidate": [], "shared": [], "other": []}
        for name in nodes:
            state = states.get(name, "unrelated")
            if state == "selected":
                groups["selected"].append(name)
            elif state in {"candidate", "group_candidate"}:
                groups["candidate"].append(name)
            elif state in {"shared", "protected"}:
                groups["shared"].append(name)
            else:
                groups["other"].append(name)

        # These are the same semantic columns used by the original PNN:
        # selected -> candidate -> shared/protected -> manual/unrelated.
        rows_per_subcolumn = 16
        row_gap = 68
        margin_x, margin_y = 85, 80
        column_gap, subcolumn_gap = 110, 185
        max_rows = max(1, min(rows_per_subcolumn, max(len(v) for v in groups.values())))
        height = max(680, margin_y * 2 + (max_rows - 1) * row_gap + 90)

        positions = {}
        cursor_x = margin_x
        for group_name in ("selected", "candidate", "shared", "other"):
            names = sorted(groups[group_name])
            if not names:
                cursor_x += 70
                continue
            subcolumns = (len(names) + rows_per_subcolumn - 1) // rows_per_subcolumn
            for index, name in enumerate(names):
                subcolumn, row = divmod(index, rows_per_subcolumn)
                x = cursor_x + subcolumn * subcolumn_gap + 28
                group_rows = min(rows_per_subcolumn, len(names) - subcolumn * rows_per_subcolumn)
                y = (height / 2 if group_rows == 1 else
                     margin_y + row * (height - 2 * margin_y - 90) / (group_rows - 1))
                positions[name] = (x, y)
            group_width = (subcolumns - 1) * subcolumn_gap + 150
            cursor_x += max(225, group_width) + column_gap

        width = max(900, int(cursor_x + margin_x))
        return positions, width, height

    def _refresh_done(self, generation, nodes, edges, node_order,
                      display_nodes, display_edges, positions, width, height,
                      image_width, image_height, scale, png, truncated, error):
        if generation != self._generation:
            return GLib.SOURCE_REMOVE
        self._loading = False
        if error:
            self.show_more_graph_button.set_sensitive(True)
            self.show_more_graph_button.set_visible(False)
            self.graph_status.set_text("Network rendering failed: " + error)
            self.status_label.set_text("The dependency graph could not be rendered. No packages were changed.")
            return GLib.SOURCE_REMOVE
        self.nodes, self.edges = nodes, edges
        self._record_dependency_history(self.graph_roots, nodes, edges, self._selected_kinds(), self.view_mode)
        self._node_order = list(node_order)
        self._displayed_nodes, self._displayed_edges = set(display_nodes), list(display_edges)
        self.positions = positions
        self._render_scale = scale
        self._display_positions = {
            name: (x * scale, y * scale) for name, (x, y) in positions.items()
        }
        self._write_graph_image(png, image_width, image_height)
        mode_label = {"simple": "Simple View", "full": "Full View"}[self.view_mode]
        if self.full and truncated:
            limited = " · user-selected package cap reached; raise the cap or set 0 for all"
        elif self.full:
            limited = " · complete connected tree recorded in history"
        else:
            limited = " · selected packages and their direct dependencies only"
        remaining = max(0, len(nodes) - len(display_nodes))
        self.graph_status.set_text(
            f"{mode_label}: showing {len(display_nodes):,} of {len(nodes):,} packages · "
            f"{len(display_edges):,} visible of {len(edges):,} relationships{limited}"
        )
        self.show_more_graph_button.set_label(
            f"Show next {self.GRAPH_BATCH_SIZE} packages · {remaining:,} remaining"
        )
        self.show_more_graph_button.set_sensitive(True)
        self.show_more_graph_button.set_visible(remaining > 0)
        self.graph_status.set_visible(True)
        self.status_label.set_text(
            "Simple View shows direct dependencies only. Full View expands the connected network recursively. "
            "The complete installed system is always checked in the background."
        )
        self.export_button.set_sensitive(bool(nodes) and not self._busy)
        return GLib.SOURCE_REMOVE

    def _write_graph_image(self, png: bytes, width: int, height: int):
        temp_path = self._image_path.with_suffix(".tmp.png")
        temp_path.write_bytes(png)
        temp_path.replace(self._image_path)
        texture = Gdk.Texture.new_from_filename(str(self._image_path))
        self.graph_picture.set_paintable(texture)
        self.graph_picture.set_size_request(width, height)

    def _show_placeholder(self, message: str):
        from io import BytesIO
        from PIL import Image, ImageDraw, ImageFont
        self._loading = False
        self.nodes, self.edges, self.positions = set(), [], {}
        self._node_order = []
        self._displayed_nodes, self._displayed_edges = set(), []
        self.show_more_graph_button.set_visible(False)
        self.show_more_graph_button.set_sensitive(True)
        self._display_positions = {}
        self._render_scale = 1.0
        self.graph_status.set_text(message)
        self.graph_status.set_visible(True)
        image = Image.new("RGB", (1100, 700), "#153C45")
        draw = ImageDraw.Draw(image)
        try:
            font = ImageFont.truetype("DejaVuSans.ttf", 24)
        except OSError:
            font = ImageFont.load_default()
        draw.text((550, 350), message, fill="#A7BEC1", font=font, anchor="mm")
        buffer = BytesIO()
        image.save(buffer, format="PNG")
        self._write_graph_image(buffer.getvalue(), 1100, 700)
        self.export_button.set_sensitive(False)

    def _show_more_graph(self, *_args):
        if self._loading or len(self._displayed_nodes) >= len(self.nodes):
            return
        self._display_limit = min(len(self.nodes), self._display_limit + self.GRAPH_BATCH_SIZE)
        self.show_more_graph_button.set_sensitive(False)
        self.show_more_graph_button.set_label("Loading next graph batch…")
        self._start_refresh(reset_display=False)

    def _graph_click(self, _gesture, _n_press, x, y):
        closest = None
        best = max(8, 30 * self._render_scale) ** 2
        for name, (nx, ny) in self._display_positions.items():
            distance = (x - nx) ** 2 + (y - ny) ** 2
            if distance < best:
                best = distance
                closest = name
        if closest:
            self.current = closest
            self.graph_roots = {closest}
            self._start_refresh()

    def _graph_right_click(self, _gesture, _n_press, x, y):
        """Open package actions when the user right-clicks a visible graph node."""
        closest = None
        best = max(14, 34 * self._render_scale) ** 2
        for name, (node_x, node_y) in self._display_positions.items():
            distance = (x - node_x) ** 2 + (y - node_y) ** 2
            if distance < best:
                best = distance
                closest = name
        if closest is not None:
            self._show_graph_context(closest, x, y)

    def _show_graph_context(self, package: str, x: float, y: float):
        popover = Gtk.Popover()
        popover.set_has_arrow(True)
        popover.set_parent(self.graph_picture)
        point = Gdk.Rectangle()
        point.x, point.y, point.width, point.height = int(x), int(y), 1, 1
        popover.set_pointing_to(point)
        actions = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        for margin in ("top", "bottom", "start", "end"):
            getattr(actions, f"set_margin_{margin}")(6)

        def close_popover():
            popover.popdown()
            popover.unparent()

        def add_action(label: str, callback, *, enabled=True):
            button = Gtk.Button(label=label)
            button.set_halign(Gtk.Align.FILL)
            button.set_sensitive(enabled)
            button.connect("clicked", lambda *_: (close_popover(), callback()))
            actions.append(button)

        add_action("Copy package name", lambda: self._copy_package_name(package))
        pkg = self.database.packages.get(package)
        state = self._layout_node_states.get(package, "unrelated")
        if package in self.plan_protected:
            add_action("Remove temporary Keep", lambda: self._set_package_keep(package, False))
        else:
            can_keep = bool(
                self.selected and pkg and not pkg.protected
                and state in {"candidate", "group_candidate"}
            )
            add_action("Keep for this review", lambda: self._set_package_keep(package, True), enabled=can_keep)
        add_action("Why this package?", lambda: self._explain_package_state(package))
        popover.set_child(actions)
        popover.popup()

    def _copy_package_name(self, package: str):
        clipboard = Gdk.Display.get_default().get_clipboard()
        clipboard.set_text(package)
        self.status_label.set_text(f"Copied package name: {package}")

    def _set_package_keep(self, package: str, keep: bool):
        if keep:
            self.plan_protected.add(package)
        else:
            self.plan_protected.discard(package)
        self._invalidate_review()
        self._start_refresh()
        self.status_label.set_text(
            f"{package} will be kept for this review." if keep
            else f"Temporary Keep removed for {package}."
        )

    def _explain_package_state(self, package: str):
        plan = self._current_plan()
        finding = plan.findings.get(package) if plan else None
        state = self._layout_node_states.get(package, "unrelated")
        if finding is not None:
            message = finding.reason
        elif self.database.packages.get(package) and self.database.packages[package].protected:
            message = "This package is protected by the system or whitelist policy."
        elif state in {"candidate", "group_candidate", "selected"}:
            message = "This package is currently an eligible candidate in the displayed dependency map. The native package manager still verifies the final removal set."
        elif state in {"shared", "protected", "manual"}:
            message = "This package is retained because it is shared, protected, or kept for this review."
        else:
            message = "This package is outside the current dependency map or removal selection."
        dialog = Gtk.MessageDialog(
            transient_for=self, modal=True, message_type=Gtk.MessageType.INFO,
            buttons=Gtk.ButtonsType.CLOSE, text=package,
        )
        dialog.set_secondary_text(message)
        dialog.present()

    def _zoom(self, factor: float):
        updated = max(0.45, min(2.0, self.zoom * factor))
        if abs(updated - self.zoom) < 0.001:
            return
        self.zoom = updated
        self._start_refresh(reset_display=False)

    def _scroll_zoom(self, _controller, _dx, dy):
        self._zoom(1.10 if dy < 0 else 0.91)
        return True

    def _drag_begin(self, _gesture, _x, _y):
        self._drag_origin = (
            self.graph_scroll.get_hadjustment().get_value(),
            self.graph_scroll.get_vadjustment().get_value(),
        )

    def _drag_update(self, _gesture, dx, dy):
        if self._drag_origin is None:
            return
        h = self.graph_scroll.get_hadjustment()
        v = self.graph_scroll.get_vadjustment()
        h.set_value(max(h.get_lower(), min(h.get_upper() - h.get_page_size(), self._drag_origin[0] - dx)))
        v.set_value(max(v.get_lower(), min(v.get_upper() - v.get_page_size(), self._drag_origin[1] - dy)))

    def _drag_end(self, *_args):
        self._drag_origin = None

    # ------------------------------------------------------------ whitelist
    def _load_whitelist(self, *_args):
        dialog = Gtk.FileChooserNative.new(
            "Import package whitelist", self, Gtk.FileChooserAction.OPEN,
            "Import", "Cancel",
        )
        filt = Gtk.FileFilter()
        filt.set_name("Text files")
        filt.add_pattern("*.txt")
        dialog.add_filter(filt)
        all_files = Gtk.FileFilter()
        all_files.set_name("All files")
        all_files.add_pattern("*")
        dialog.add_filter(all_files)
        dialog.connect("response", self._whitelist_response)
        dialog.show()

    def _whitelist_response(self, dialog, response):
        if response != Gtk.ResponseType.ACCEPT:
            dialog.destroy()
            return
        file = dialog.get_file()
        source = Path(file.get_path()) if file and file.get_path() else None
        dialog.destroy()
        if not source:
            return
        self._set_busy(True, "Importing whitelist and refreshing package database…")

        def worker():
            try:
                names, invalid = parse_package_names(
                    source.read_text(encoding="utf-8", errors="replace")
                )
                if not names:
                    raise ValueError("No valid package names were found in that whitelist.")
                target = user_whitelist_path()
                existing, _ = parse_package_names(
                    target.read_text(encoding="utf-8", errors="replace")
                ) if target.is_file() else (set(), [])
                merged = existing | names
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(
                    "# Imported Package Guard protection whitelist\n"
                    + "\n".join(sorted(merged)) + "\n", encoding="utf-8"
                )
                database = load_database()
                GLib.idle_add(self._whitelist_done, database, names, merged, invalid, None)
            except Exception as exc:
                GLib.idle_add(self._whitelist_done, None, set(), set(), [], str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _whitelist_done(self, database, names, merged, invalid, error):
        self._set_busy(False, "Whitelist import failed." if error else "Whitelist updated.")
        if error:
            self.status_label.set_text(f"Whitelist import failed: {error}")
            return GLib.SOURCE_REMOVE
        self.database = database
        self._network_cache.clear()
        self._reindex_database()
        # A newly imported whitelist always wins over the temporary purge list.
        # Remove conflicts immediately so they cannot reach the package-manager review.
        whitelist_conflicts = {
            name for name in self.purge_list
            if name in self.database.packages and self.database.packages[name].custom_protected
        }
        self.purge_list.difference_update(whitelist_conflicts)
        self._update_purge_list_label()
        self.selected = {
            name for name in self.selected
            if name in self.database.packages and not self.database.packages[name].protected
        }
        self.graph_roots = set(self.selected) if self.selected else (
            {self.current} if self.current else set()
        )
        self.plan_protected.clear()
        self._invalidate_review()
        if self._simple_purge_view:
            self._set_simple_summary(
                "Whitelist updated. Whitelisted packages cannot be added to the Purge List.\n\n"
                "Current Purge List:\n" + ("\n".join(sorted(self.purge_list)) or "None")
            )
        if not self._simple_purge_view:
            self._populate_list()
            self._start_refresh()
        message = (
            f"Imported {len(names)} package name(s). "
            f"{len(merged)} total custom whitelist entries are now active."
        )
        if whitelist_conflicts:
            message += " Removed from purge list because they are now protected: " + ", ".join(sorted(whitelist_conflicts))
        if invalid:
            message += f" Ignored {len(invalid)} invalid token(s)."
        self.status_label.set_text(message)
        return GLib.SOURCE_REMOVE

    # ------------------------------------------------------ review helpers
    def _current_plan(self):
        """Return only a worker-produced plan; never analyze the whole system in a GTK callback."""
        if not self.selected:
            return None
        if self.plan is not None and set(self.plan.requested) == set(self.selected):
            return self.plan
        key = (id(self.database), frozenset(self.selected), frozenset(self.plan_protected))
        if key == self._preview_plan_key:
            return self._preview_plan
        return None

    # ------------------------------------------------------- safe removal

    def _set_busy(self, busy: bool, message: str):
        self._busy = busy
        self.whitelist_button.set_sensitive(not busy)
        self.import_purge_button.set_sensitive(not busy)
        self.left_panel.set_sensitive(not busy)
        self.center_panel.set_sensitive(not busy)
        self.relation_bar.set_sensitive(not busy)
        self.mode_select.set_sensitive(not busy)
        self.full_limit_spin.set_sensitive(not busy)
        self.export_button.set_sensitive(not busy and (self._simple_purge_view or bool(self.nodes)))
        self.command_entry.set_sensitive(not busy)
        self.map_toggle.set_sensitive(not busy)
        self.purge_button.set_sensitive(not busy)
        self.status_label.set_text(message)

    def _analyze(self):
        if self._busy:
            return
        if not self.selected:
            self.status_label.set_text("Enter package names or upload a Purge list before pressing Delete.")
            return
        selected = set(self.selected)
        manual = set(self.plan_protected)
        self.graph_roots = set(selected)
        self.purge_button.set_sensitive(False)
        if not self._simple_purge_view:
            self._start_refresh()
        self._set_busy(True, f"Checking dependencies and preparing the {manager_label(self.database.manager)} removal plan…")
        def worker():
            db = None
            plan = None
            try:
                db = load_database()
                plan = analyze_removal(db, selected, manual)
                if plan.blocked:
                    reasons = "\n".join(f"{name}: {plan.findings[name].reason}" for name in plan.blocked)
                    raise RuntimeError("BLOCKED: a selected package is still required by installed packages outside this removal group.\n\n" + reasons)
                simulation = preview_removal(db, plan)
                lines = [f"{manager_label(db.manager)} REMOVAL REVIEW", "", "Selected packages:"]
                lines.extend(f"  {name}" for name in plan.requested)
                lines += ["", "Packages in the generated removal plan:"]
                lines.extend(f"  {name}" for name in simulation.removed)
                lines += ["", "Exact command:", "  " + format_removal_command(db, plan)]
                kept = [finding for finding in plan.findings.values() if finding.status in {"shared", "protected", "manual"}]
                lines += ["", f"Protected / shared dependencies retained: {len(kept)}"]
                if getattr(simulation, "verified", False):
                    lines += ["", f"{manager_label(db.manager)} read-only transaction simulation matches the plan. No packages have been changed."]
                else:
                    lines += ["", "DNF will verify its solver transaction after confirmation. No packages have been changed."]
                GLib.idle_add(self._analysis_done, db, plan, simulation, "\n".join(lines), None)
            except Exception as exc:
                GLib.idle_add(self._analysis_done, db, plan, None, str(exc), exc)

        threading.Thread(target=worker, daemon=True).start()

    def _analysis_done(self, database, plan, simulation, report, error):
        self._set_busy(False, "Removal review blocked or failed." if error else f"{manager_label(self.database.manager)} removal plan prepared. No packages have been changed.")
        self._show_simple_analysis(plan, simulation, str(error) if error else None)
        if not error:
            self.database, self.plan, self.simulation = database, plan, simulation
            self._network_cache.clear()
            self._reindex_database()
            if not self._simple_purge_view:
                self._populate_list()
                self._start_refresh()
            self.purge_button.set_sensitive(True)
            self.purge_button.set_visible(True)
            self._continue_delete_actions()
        else:
            self._pending_delete_actions.clear()
            self._invalidate_review()
            self.purge_button.set_sensitive(True)
        return GLib.SOURCE_REMOVE


    def _choose_delete_action(self):
        """Show the available actions immediately after the user presses Delete.

        Check buttons intentionally allow more than one action. When several are
        selected, Package Guard performs them in this fixed order: simulation,
        save CLI script, then real deletion (which has its own confirmation).
        """
        if self._busy or not self.selected:
            return
        self._pending_delete_actions.clear()
        dialog = Gtk.Dialog(title="Choose Delete actions", transient_for=self, modal=True)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Continue", Gtk.ResponseType.ACCEPT)
        dialog.set_default_size(480, 320)
        content = dialog.get_content_area()
        content.set_spacing(10)
        content.set_margin_top(16)
        content.set_margin_bottom(16)
        content.set_margin_start(18)
        content.set_margin_end(18)

        intro = Gtk.Label(
            label="Select one or more actions. You can combine them. "
                  "Real deletion always asks for a separate confirmation."
        )
        intro.set_wrap(True)
        intro.set_xalign(0)
        content.append(intro)

        checks = {
            "simulation": Gtk.CheckButton(label="Simulation only"),
            "script": Gtk.CheckButton(label="Save CLI script (choose file name and location)"),
            "real": Gtk.CheckButton(label="Real deletion (requires confirmation)"),
        }
        for key in ("simulation", "script", "real"):
            checks[key].set_active(False)
            content.append(checks[key])

        dialog.connect("response", self._delete_action_response, checks)
        dialog.present()

    def _delete_action_response(self, dialog, response, checks):
        dialog.destroy()
        if response != Gtk.ResponseType.ACCEPT:
            self._pending_delete_actions.clear()
            self.status_label.set_text("Delete cancelled. No packages were changed.")
            self.purge_button.set_sensitive(True)
            return

        actions = [name for name in ("simulation", "script", "real") if checks[name].get_active()]
        if not actions:
            self.status_label.set_text("Select at least one Delete action.")
            self.purge_button.set_sensitive(True)
            return

        self._pending_delete_actions = actions
        self._analyze()

    def _continue_delete_actions(self):
        """Run the checked actions sequentially after the fresh plan is ready."""
        if not self._pending_delete_actions:
            return
        action = self._pending_delete_actions.pop(0)

        if action == "simulation":
            if self.database.manager == "apt":
                if not self.simulation or not getattr(self.simulation, "verified", False):
                    self._pending_delete_actions.clear()
                    self.status_label.set_text("APT simulation could not be verified. No packages were changed.")
                    return
                self.status_label.set_text("APT read-only simulation verified. No packages were changed.")
                GLib.idle_add(self._continue_delete_actions)
                return
            self._request_simulation_password(
                set(self.plan.requested), set(self.plan_protected),
                set(self.simulation.removed), on_success=self._continue_delete_actions,
            )
            return

        if action == "script":
            self._save_cli_script()
            return

        if action == "real":
            self._confirm_purge()
            return

        self._pending_delete_actions.clear()
        self.status_label.set_text("Unknown Delete action. No packages were changed.")

    def _save_cli_script(self):
        if not self.plan:
            self._pending_delete_actions.clear()
            self.status_label.set_text("A removal plan is required before generating a CLI script.")
            return
        try:
            script = build_removal_script(sorted(self.plan.requested))
        except Exception as exc:
            self._pending_delete_actions.clear()
            self.status_label.set_text(f"Could not generate CLI script: {exc}")
            return

        dialog = Gtk.FileChooserNative.new(
            "Save Package Guard CLI script", self, Gtk.FileChooserAction.SAVE,
            "Save", "Cancel",
        )
        dialog.set_current_name("package-guard-remove.sh")
        script_filter = Gtk.FileFilter()
        script_filter.set_name("Shell script (*.sh)")
        script_filter.add_pattern("*.sh")
        dialog.add_filter(script_filter)
        self._script_save_dialog = dialog
        dialog.connect("response", self._save_cli_script_response, script)
        dialog.show()

    def _save_cli_script_response(self, dialog, response, script):
        selected_file = dialog.get_file() if response == Gtk.ResponseType.ACCEPT else None
        target = Path(selected_file.get_path()) if selected_file and selected_file.get_path() else None
        dialog.destroy()
        self._script_save_dialog = None

        if response != Gtk.ResponseType.ACCEPT:
            self._pending_delete_actions.clear()
            self.status_label.set_text("CLI script save cancelled. No packages were changed.")
            return
        if target is None:
            self._pending_delete_actions.clear()
            self.status_label.set_text("Choose a valid file name for the CLI script.")
            return
        if target.suffix.lower() != ".sh":
            target = target.with_suffix(".sh")
        try:
            target.write_text(script, encoding="utf-8")
            target.chmod(0o755)
        except OSError as exc:
            self._pending_delete_actions.clear()
            self.status_label.set_text(f"Could not save CLI script: {exc}")
            return

        self.status_label.set_text(f"CLI script saved to {target}")
        self._continue_delete_actions()

    def _request_simulation_password(self, selected, manual, expected_removed, on_success=None):
        dialog = Gtk.Dialog(title="Administrator authorization for DNF simulation", transient_for=self, modal=True)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Run simulation", Gtk.ResponseType.ACCEPT)
        content = dialog.get_content_area()
        content.set_spacing(10)
        content.set_margin_top(16); content.set_margin_bottom(16)
        content.set_margin_start(18); content.set_margin_end(18)
        label = Gtk.Label(label="DNF needs administrator authorization to solve this read-only transaction. This option will not remove or change packages.")
        label.set_wrap(True); label.set_xalign(0)
        content.append(label)
        entry = Gtk.PasswordEntry()
        entry.set_show_peek_icon(True)
        entry.set_placeholder_text("User password")
        content.append(entry)
        def response(dlg, result):
            password = entry.get_text(); entry.set_text(""); dlg.destroy()
            if result != Gtk.ResponseType.ACCEPT or not password:
                self._pending_delete_actions.clear()
                self.status_label.set_text("DNF simulation cancelled. No packages were changed.")
                return
            self._set_busy(True, "Running DNF read-only transaction simulation…")
            password_holder = [password]
            def worker():
                try:
                    fresh_db = load_database()
                    fresh_plan = analyze_removal(fresh_db, selected, manual)
                    if fresh_plan.blocked or set(fresh_plan.removable) != expected_removed:
                        raise RuntimeError("The dependency plan changed. Review it again before continuing.")
                    checked = verify_removal(fresh_db, fresh_plan, password=password_holder[0])
                    if set(checked.removed) != expected_removed:
                        raise RuntimeError("DNF's simulation differs from the approved plan.")
                    GLib.idle_add(self._simulation_done, "DNF read-only simulation verified. No packages were changed.", None, on_success)
                except Exception as exc:
                    GLib.idle_add(self._simulation_done, "DNF simulation failed. No packages were changed.", str(exc), None)
                finally:
                    password_holder[0] = ""
            threading.Thread(target=worker, daemon=True).start()
        dialog.connect("response", response)
        dialog.present()
        entry.grab_focus()

    def _simulation_done(self, message: str, error: str | None, on_success=None):
        self._set_busy(False, message if not error else "DNF simulation could not be verified.")
        self.status_label.set_text(message if not error else message + " " + error)
        if error:
            self._pending_delete_actions.clear()
            self._set_simple_summary(message + "\n\n" + error)
        elif on_success is not None:
            on_success()
        return GLib.SOURCE_REMOVE

    def _confirm_purge(self, *_args):
        if not self.plan or not self.simulation or self._busy:
            return
        dialog = Gtk.MessageDialog(
            transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.CANCEL, text="Confirm package removal",
        )
        dialog.set_secondary_text(
            "The following packages are in the generated removal plan:\n" + "\n".join(self.simulation.removed)
            + "\n\nCommand:\n" + format_removal_command(self.database, self.plan)
            + "\n\nThis changes the installed system. Package Guard will rebuild the plan and verify the package-manager transaction before execution."
        )
        dialog.add_button("Confirm Delete", Gtk.ResponseType.ACCEPT)
        dialog.connect("response", self._confirm_response)
        dialog.present()

    def _confirm_response(self, dialog, response):
        dialog.destroy()
        if response != Gtk.ResponseType.ACCEPT:
            self.purge_button.set_sensitive(True)
            self.status_label.set_text("Purge cancelled. No packages were changed.")
            return
        if not self.plan or not self.simulation:
            return
        selected = set(self.selected)
        manual = set(self.plan_protected)
        old_removed = set(self.simulation.removed)
        self._request_execution_password(selected, manual, old_removed)

    def _request_execution_password(self, selected, manual, old_removed):
        dialog = Gtk.Dialog(
            title="Administrator password required", transient_for=self, modal=True
        )
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Delete packages", Gtk.ResponseType.ACCEPT)
        content = dialog.get_content_area()
        content.set_spacing(10)
        content.set_margin_top(16)
        content.set_margin_bottom(16)
        content.set_margin_start(18)
        content.set_margin_end(18)
        label = Gtk.Label(
            label=f"Enter your administrator password to recheck and apply the confirmed {manager_label(self.database.manager)} removal.\n\n"
                  "Package Guard will rebuild the dependency plan and verify the exact package-manager transaction before execution."
        )
        label.set_xalign(0)
        label.set_wrap(True)
        content.append(label)
        password_entry = Gtk.PasswordEntry()
        password_entry.set_show_peek_icon(True)
        password_entry.set_placeholder_text("User password")
        password_entry.set_hexpand(True)
        content.append(password_entry)
        dialog.connect(
            "response", self._execution_password_response,
            password_entry, selected, manual, old_removed,
        )
        dialog.present()
        password_entry.grab_focus()

    def _execution_password_response(self, dialog, response, password_entry,
                                     selected, manual, old_removed):
        password = password_entry.get_text()
        password_entry.set_text("")
        dialog.destroy()
        if response != Gtk.ResponseType.ACCEPT:
            self.purge_button.set_sensitive(True)
            self.status_label.set_text("Purge cancelled. No packages were changed.")
            return
        if not password:
            self.purge_button.set_sensitive(True)
            self.status_label.set_text("No password entered. No packages were changed.")
            return
        self._last_requested_targets = sorted(selected)
        self._set_busy(True, f"Rechecking the installed package database and {manager_label(self.database.manager)} transaction before deletion…")

        def worker():
            succeeded = False
            entered_password = password
            try:
                fresh_db = load_database()
                fresh_plan = analyze_removal(fresh_db, selected, manual)
                if fresh_plan.blocked:
                    raise RuntimeError(
                        "A selected package became protected by a retained dependency. Nothing was removed."
                    )
                # Authenticate for the final simulation, compare it with the
                # confirmed transaction, then authenticate again for purge.
                # This avoids relying on sudo timestamp behavior across GTK
                # worker subprocesses or distributions' sudoers settings.
                fresh_simulation = verify_removal(fresh_db, fresh_plan, password=entered_password)
                if set(fresh_simulation.removed) != old_removed:
                    raise RuntimeError(
                        f"{manager_label(fresh_db.manager)}'s removal set changed after review. Nothing was removed; review the new plan."
                    )
                code = int(apply_removal(fresh_simulation, password=entered_password))
                succeeded = code == 0
                label = manager_label(fresh_db.manager)
                message = (
                    f"{label} removal command completed (exit {code})." if succeeded
                    else f"{label} removal failed (exit {code})."
                )
                GLib.idle_add(self._purge_done, message, succeeded)
            except Exception as exc:
                GLib.idle_add(self._purge_done, f"Purge was not completed:\n{exc}", False)
            finally:
                entered_password = ""

        threading.Thread(target=worker, daemon=True).start()

    def _purge_done(self, message: str, succeeded: bool):
        self._set_busy(False, message.splitlines()[0])
        self._invalidate_review()
        self.plan_protected.clear()
        requested = set(getattr(self, "_last_requested_targets", ()))
        try:
            self.database = load_database()
            self._network_cache.clear()
            self._reindex_database()
        except Exception as exc:
            report_error = f"{message}\nCould not reload the installed package database: {exc}"
            self._show_simple_result(requested, None, report_error)
            self._show_result_dialog(requested, None, report_error)
            self.status_label.set_text(report_error)
            return GLib.SOURCE_REMOVE

        installed = self.database.installed_names()
        remaining = requested & installed
        self.purge_list = set(remaining)
        self.selected = set(remaining)
        self.graph_roots = set(remaining)
        self._update_purge_list_label()
        still_installed = requested & installed
        verified_success = succeeded and not still_installed
        final_message = message if verified_success else (
            message + "\nThe package manager returned, but one or more requested packages are still installed."
            if succeeded else message
        )
        self._show_simple_result(requested, installed, None if verified_success else final_message)
        self._show_result_dialog(requested, installed, None if verified_success else final_message)
        if not remaining:
            self.command_entry.set_text("")
            self.current = choose_initial_root(self.database) or ""
            self._generation += 1
            if self._graph_cancel_event is not None:
                self._graph_cancel_event.set()
            self.nodes.clear(); self.edges.clear(); self._node_order.clear()
            self.positions.clear(); self._displayed_nodes.clear()
            self._displayed_edges.clear(); self._display_positions.clear()
            self._last_svg = ""
            if not self._simple_purge_view:
                self._show_placeholder("The previous dependency tree was cleared after deletion")
        else:
            self.current = sorted(remaining)[0]
        if not self._simple_purge_view:
            self._populate_list()
            if self.current:
                    self._start_refresh()
        self.status_label.set_text(final_message)
        return GLib.SOURCE_REMOVE

    def _show_result_dialog(self, requested, installed_after, message=None):
        rows = build_result_report(requested, installed_after, message)
        report = "\n".join(text for text, _style in rows)
        dialog = Gtk.MessageDialog(
            transient_for=self,
            modal=True,
            message_type=(Gtk.MessageType.INFO if installed_after is not None and not (set(requested) & set(installed_after)) else Gtk.MessageType.WARNING),
            buttons=Gtk.ButtonsType.OK,
            text="Package removal result",
        )
        dialog.set_secondary_text(report)
        dialog.present()

    # --------------------------------------------------------------- export
    def _export(self, *_args):
        if self._simple_purge_view:
            dialog = Gtk.FileChooserNative.new(
                "Export Package Guard review", self, Gtk.FileChooserAction.SAVE,
                "Save", "Cancel",
            )
            dialog.set_current_name("package-guard-review.txt")
            file_filter = Gtk.FileFilter()
            file_filter.set_name("Text report (*.txt)")
            file_filter.add_pattern("*.txt")
            dialog.add_filter(file_filter)
            dialog.connect("response", self._export_simple_report_response)
            dialog.show()
            return
        if not self.nodes:
            self.status_label.set_text("Select a package to build its dependency map before exporting.")
            return
        dialog = Gtk.Dialog(title="Export dependency network", transient_for=self, modal=True)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Export", Gtk.ResponseType.ACCEPT)
        content = dialog.get_content_area()
        content.set_spacing(10)
        content.set_margin_top(12)
        content.set_margin_bottom(12)
        content.set_margin_start(16)
        content.set_margin_end(16)
        title = Gtk.Label(label="Choose export formats")
        title.add_css_class("heading")
        title.set_xalign(0)
        content.append(title)
        checks = {}
        for key, label in (("png", "PNG - dependency map image"),
                           ("txt", "TXT - readable dependency branches"),
                           ("svg", "SVG - complete vector graph"),
                           ("md", "MD - Mermaid diagram with arrows")):
            check = Gtk.CheckButton(label=label)
            check.set_active(True)
            content.append(check)
            checks[key] = check
        dialog.connect("response", self._export_dialog_response, checks)
        dialog.present()

    def _export_simple_report_response(self, dialog, response):
        if response != Gtk.ResponseType.ACCEPT:
            dialog.destroy()
            return
        selected_file = dialog.get_file()
        target = Path(selected_file.get_path()) if selected_file and selected_file.get_path() else None
        dialog.destroy()
        if target is None:
            self.status_label.set_text("Choose a valid file name for the report.")
            return
        if target.suffix.lower() != ".txt":
            target = target.with_suffix(".txt")
        try:
            buffer = self.simple_summary.get_buffer()
            start, end = buffer.get_bounds()
            report = buffer.get_text(start, end, True).strip()
            if not report:
                report = "Package Guard Purge List\n\n" + "\n".join(sorted(self.purge_list))
            if self.purge_list:
                report += "\n\nPURGE LIST\n" + "\n".join(sorted(self.purge_list))
            if self.simulation and self.simulation.verified:
                report += f"\n\n{manager_label(self.database.manager)} transaction simulation verified. No changes were made during review.\n"
            target.write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            self.status_label.set_text(f"Export failed: {exc}")
            return
        self.status_label.set_text(f"Review exported to {target}")

    def _export_dialog_response(self, dialog, response, checks):
        if response != Gtk.ResponseType.ACCEPT:
            dialog.destroy()
            return
        formats = {name for name, check in checks.items() if check.get_active()}
        dialog.destroy()
        if not formats:
            self.status_label.set_text("Select at least one export format.")
            return
        self._export_formats = formats
        folder_dialog = Gtk.FileChooserNative.new(
            "Choose export destination", self, Gtk.FileChooserAction.SELECT_FOLDER,
            "Choose folder", "Cancel",
        )
        folder_dialog.connect("response", self._export_folder_response)
        folder_dialog.show()

    def _export_folder_response(self, dialog, response):
        if response != Gtk.ResponseType.ACCEPT:
            dialog.destroy()
            return
        selected_file = dialog.get_file()
        target = Path(selected_file.get_path()) if selected_file and selected_file.get_path() else None
        dialog.destroy()
        if target is None or not target.is_dir():
            self.status_label.set_text("Choose a valid destination folder.")
            return
        self._run_export(set(self._export_formats), target)

    def _run_export(self, formats: set[str], target: Path):
        self.export_button.set_sensitive(False)
        self.status_label.set_text("Exporting dependency network…")
        database = self.database
        roots = set(self._roots_for_graph())
        nodes = set(self.nodes)
        edges = list(self.edges)
        manual = set(self.plan_protected)
        width_hint, height_hint = self._base_image_size

        def worker():
            try:
                positions, full_width, full_height = self._layout_nodes(
                    database, nodes, roots, manual, width_hint, height_hint
                )
                exported = []
                if "png" in formats:
                    png_path = target / "dependency-network.png"
                    png_path.write_bytes(render_png(
                        database, nodes, edges, positions, roots=roots,
                        plan_protected=manual, zoom=1.0,
                    ))
                    exported.append(png_path.name)
                if "txt" in formats:
                    txt_path = target / "dependency-network.txt"
                    txt_path.write_text(
                        render_network_text(database, roots, nodes, edges, plan_protected=manual),
                        encoding="utf-8",
                    )
                    exported.append(txt_path.name)
                if "md" in formats:
                    md_path = target / "dependency-network.md"
                    md_path.write_text(
                        render_mermaid(database, nodes, edges, roots=roots, plan_protected=manual),
                        encoding="utf-8",
                    )
                    exported.append(md_path.name)
                if "svg" in formats:
                    svg_path = target / "dependency-network.svg"
                    svg_path.write_text(
                        render_svg(database, nodes, edges, positions, roots=roots,
                                   plan_protected=manual, width=full_width, height=full_height),
                        encoding="utf-8",
                    )
                    exported.append(svg_path.name)
                GLib.idle_add(
                    self._export_done,
                    f"Exported {', '.join(exported)} to {target}", None,
                )
            except Exception as exc:
                GLib.idle_add(self._export_done, "Export failed.", str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _export_done(self, message, error):
        self.export_button.set_sensitive(not self._busy and (self._simple_purge_view or bool(self.nodes)))
        self.status_label.set_text(f"{message} {error or ''}".strip())
        return GLib.SOURCE_REMOVE

