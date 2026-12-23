from __future__ import annotations

import fcntl
import os
from pathlib import Path
import pty
import re
import struct
import subprocess
import sys
import termios


def _load_gtk():
    import gi

    gi.require_version("Gtk", "4.0")
    from gi.repository import Gtk, GLib, Gdk

    return Gtk, GLib, Gdk


def main() -> int:
    try:
        Gtk, GLib, Gdk = _load_gtk()
    except (ImportError, ValueError) as exc:
        print("Simple Mode requires GTK 4 Python bindings. Run ./install.sh first.", file=sys.stderr)
        print(f"Missing module: {exc}", file=sys.stderr)
        return 1

    from .theme import install_theme

    class SimpleTerminalWindow(Gtk.ApplicationWindow):
        def __init__(self, application):
            super().__init__(application=application, title="Package Guard | Simple Mode")
            self.set_default_size(650, 410)
            self.set_size_request(540, 340)
            self.add_css_class("pg-window")
            self._css_provider = install_theme(Gtk, Gdk)
            self.master_fd: int | None = None
            self.process: subprocess.Popen | None = None
            self.output_text = ""
            self.uploaded_purge_names: list[str] = []
            self._closing = False

            root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            root.add_css_class("pg-root")
            root.set_margin_top(8)
            root.set_margin_bottom(8)
            root.set_margin_start(10)
            root.set_margin_end(10)
            self.set_child(root)

            header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            header.add_css_class("pg-header-card")
            root.append(header)
            mark = Gtk.Label(label="PG")
            mark.add_css_class("pg-mark")
            header.append(mark)
            title_stack = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            title = Gtk.Label(label="Package Guard")
            title.add_css_class("pg-app-title")
            title.set_xalign(0)
            title_stack.append(title)
            subtitle = Gtk.Label(label="Simple Mode · Package removal terminal")
            subtitle.add_css_class("pg-subtitle")
            subtitle.set_xalign(0)
            title_stack.append(subtitle)
            header.append(title_stack)
            header.append(Gtk.Box(hexpand=True))
            self.upload_purge_button = Gtk.Button(label="Upload Purge")
            self.upload_whitelist_button = Gtk.Button(label="Upload Whitelist")
            header.append(self.upload_purge_button)
            header.append(self.upload_whitelist_button)
            self.upload_purge_button.connect("clicked", self.on_upload_purge)
            self.upload_whitelist_button.connect("clicked", self.on_upload_whitelist)

            database_card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            database_card.add_css_class("pg-status-card")
            root.append(database_card)
            self.database_label = Gtk.Label(label="Loading installed package database...")
            self.database_label.set_xalign(0)
            self.database_label.add_css_class("pg-status")
            database_card.append(self.database_label)

            terminal_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            terminal_card.add_css_class("pg-card")
            terminal_card.set_vexpand(True)
            root.append(terminal_card)
            terminal_label = Gtk.Label(label="Terminal View")
            terminal_label.set_xalign(0)
            terminal_label.add_css_class("pg-section-title")
            terminal_card.append(terminal_label)

            terminal_frame = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            terminal_frame.add_css_class("pg-terminal-frame")
            terminal_frame.set_vexpand(True)
            terminal_card.append(terminal_frame)
            self.terminal = Gtk.TextView()
            self.terminal.set_editable(False)
            self.terminal.set_cursor_visible(False)
            self.terminal.set_monospace(True)
            self.terminal.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            self.terminal.add_css_class("pg-terminal-view")
            self.terminal_buffer = self.terminal.get_buffer()
            terminal_scroll = Gtk.ScrolledWindow()
            terminal_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            terminal_scroll.set_hexpand(True)
            terminal_scroll.set_vexpand(True)
            terminal_scroll.set_child(self.terminal)
            terminal_frame.append(terminal_scroll)

            command_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            command_row.add_css_class("pg-card")
            root.append(command_row)
            self.command_prefix = Gtk.Label(label="sudo apt purge")
            self.command_prefix.add_css_class("depends")
            self.command_prefix.add_css_class("monospace")
            command_row.append(self.command_prefix)
            self.command_entry = Gtk.Entry()
            self.command_entry.set_hexpand(True)
            self.command_entry.set_placeholder_text("package-name package-name package-name")
            self.command_entry.connect("activate", self.on_send)
            self.command_entry.connect("changed", self.on_command_changed)
            command_row.append(self.command_entry)
            self.purge_button = Gtk.Button(label="Purge")
            self.purge_button.add_css_class("destructive-action")
            self.purge_button.connect("clicked", self.on_purge)
            command_row.append(self.purge_button)

            list_header = Gtk.Label(label="Purge List")
            list_header.set_xalign(0)
            list_header.add_css_class("pg-section-title")
            self.purge_list_label = Gtk.Label(
                label="No packages in the list. Type package names above or use Upload Purge."
            )
            self.purge_list_label.set_xalign(0)
            self.purge_list_label.set_wrap(True)
            self.purge_list_label.add_css_class("pg-muted")
            purge_list_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            purge_list_card.add_css_class("pg-card")
            purge_list_card.append(list_header)
            purge_list_card.append(self.purge_list_label)
            purge_list_card.set_visible(False)
            root.append(purge_list_card)

            self.status_label = Gtk.Label(label="Simple Mode uses the same text workflow without the dependency-graph preview.")
            self.status_label.set_xalign(0)
            self.status_label.set_wrap(True)
            self.status_label.add_css_class("pg-muted")
            root.append(self.status_label)

            self._configure_system_label()
            self._start_cli()
            self.connect("close-request", self.on_close)

        def _configure_system_label(self):
            try:
                from .core import load_database
                from .transaction import manager_label

                database = load_database()
                label = manager_label(database.manager)
                self.database_label.set_text(
                    f"{label} package database · {len(database.packages):,} installed packages"
                )
                prefix = "sudo apt purge" if database.manager == "apt" else "sudo dnf remove"
                self.command_prefix.set_text(prefix)
            except Exception as exc:
                self.database_label.set_text(f"Package database unavailable: {exc}")

        def _start_cli(self):
            try:
                master_fd, slave_fd = pty.openpty()
                try:
                    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 28, 105, 0, 0))
                    env = os.environ.copy()
                    env["TERM"] = "dumb"
                    env["PYTHONUNBUFFERED"] = "1"
                    self.process = subprocess.Popen(
                        [sys.executable, "-u", "-m", "package_guard.cli", "--simple"],
                        stdin=slave_fd,
                        stdout=slave_fd,
                        stderr=slave_fd,
                        close_fds=True,
                        start_new_session=True,
                        env=env,
                    )
                finally:
                    os.close(slave_fd)
                os.set_blocking(master_fd, False)
                self.master_fd = master_fd
                GLib.timeout_add(60, self._read_pty)
            except (OSError, subprocess.SubprocessError) as exc:
                self._append_output(f"Could not start the text workflow: {exc}\n")

        def _append_output(self, text: str):
            if not text:
                return
            text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
            self.output_text = (self.output_text + text)[-30000:]
            end = self.terminal_buffer.get_end_iter()
            self.terminal_buffer.insert(end, text)
            end = self.terminal_buffer.get_end_iter()
            self.terminal.scroll_to_iter(end, 0.0, False, 0.0, 1.0)

        def _read_pty(self):
            if self.master_fd is None:
                return False
            try:
                while True:
                    data = os.read(self.master_fd, 65536)
                    if not data:
                        break
                    self._append_output(data.decode("utf-8", errors="replace"))
            except BlockingIOError:
                pass
            except OSError:
                self.status_label.set_text("The text workflow has closed.")
                return False
            if self.process and self.process.poll() is not None:
                self.status_label.set_text("The text workflow has closed.")
                return False
            return True

        def _send_line(self, value: str):
            if self.master_fd is None or self.process is None or self.process.poll() is not None:
                self._append_output("\nThe text workflow is not running. Restart Simple Mode.\n")
                return
            try:
                os.write(self.master_fd, value.encode("utf-8", errors="strict") + b"\n")
            except (OSError, UnicodeEncodeError) as exc:
                self._append_output(f"\nCould not send input: {exc}\n")

        def _phase(self) -> str:
            markers = {
                "initial": "Enter package names now, or leave this blank and choose Upload purge list.",
                "main": "0 - Exit",
                "whitelist": "5 - Back",
                "review": "DEPENDENCY REVIEW",
                "optional": "Add GREEN/BLUE Recommends or Suggests packages",
                "keep": "Keep any GREEN/BLUE Depends packages instead",
                "purge_path": "TXT purge-list path:",
                "whitelist_path": "Whitelist TXT path:",
            }
            positions = [(self.output_text.rfind(marker), name) for name, marker in markers.items()]
            position, phase = max(positions, default=(-1, "unknown"))
            return phase if position >= 0 else "unknown"

        def on_command_changed(self, entry):
            value = entry.get_text().strip()
            value = re.sub(
                r"^(?:sudo\s+)?(?:apt(?:-get)?\s+purge|dnf\s+remove)\s+",
                "", value, flags=re.IGNORECASE,
            ).strip()
            names = [token for token in re.split(r"[\s,]+", value) if token]
            if names:
                shown = ", ".join(names[:30])
                if len(names) > 30:
                    shown += f" … and {len(names) - 30} more"
                self.purge_list_label.set_text(shown)
            elif self.uploaded_purge_names:
                self.purge_list_label.set_text(", ".join(self.uploaded_purge_names[:30]))
            else:
                self.purge_list_label.set_text(
                    "No packages in the list. Type package names above or use Upload Purge."
                )

        def on_send(self, *_args):
            value = self.command_entry.get_text().strip()
            self.command_entry.set_text("")
            if value:
                self._send_line(value)

        def on_purge(self, *_args):
            phase = self._phase()
            packages = self.command_entry.get_text().strip()
            packages = re.sub(
                r"^(?:sudo\s+)?(?:apt(?:-get)?\s+purge|dnf\s+remove)\s+",
                "", packages, flags=re.IGNORECASE,
            ).strip()
            self.command_entry.set_text("")
            if phase == "initial":
                if not packages:
                    self._append_output("\nEnter at least one package name first.\n")
                    return
                # Stage the requested names, then choose the CLI Purge action.
                self._send_line(packages)
                self._send_line("1")
            elif phase == "main":
                self._send_line("1")
                if packages:
                    # When no list is staged, Purge asks for a fresh package list.
                    self._send_line(packages)
            else:
                self._append_output("\nFinish the current review or return to the main menu before starting another purge.\n")

        def _choose_txt(self, title: str, callback):
            dialog = Gtk.FileChooserNative.new(
                title, self, Gtk.FileChooserAction.OPEN, "Open", "Cancel"
            )
            file_filter = Gtk.FileFilter()
            file_filter.set_name("TXT files only")
            file_filter.add_pattern("*.txt")
            dialog.add_filter(file_filter)

            def response(native, response_id):
                if response_id == Gtk.ResponseType.ACCEPT:
                    file = native.get_file()
                    path = Path(file.get_path()) if file else None
                    if path is None or path.suffix.lower() != ".txt":
                        self._append_output("\nOnly TXT files are accepted.\n")
                    else:
                        callback(path)
                native.destroy()

            dialog.connect("response", response)
            dialog.show()

        def on_upload_purge(self, *_args):
            def selected(path: Path):
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                    self.uploaded_purge_names = [
                        token for line in text.splitlines()
                        for token in re.split(r"[\s,]+", line.split("#", 1)[0].strip()) if token
                    ]
                    shown = ", ".join(self.uploaded_purge_names[:30]) or "No package names found."
                    if len(self.uploaded_purge_names) > 30:
                        shown += f" … and {len(self.uploaded_purge_names) - 30} more"
                    self.purge_list_label.set_text(shown)
                except OSError as exc:
                    self._append_output(f"\nCould not read TXT file: {exc}\n")
                    return

                phase = self._phase()
                if phase == "initial":
                    self._send_line(str(path))
                elif phase == "main":
                    self._send_line("2")
                    self._send_line(str(path))
                else:
                    self._append_output("\nUpload Purge is available at the initial prompt or main menu. Finish the current prompt first.\n")

            self._choose_txt("Choose a TXT purge list", selected)

        def on_upload_whitelist(self, *_args):
            def selected(path: Path):
                phase = self._phase()
                if phase == "initial":
                    self._send_line("")
                    self._send_line("3")
                    self._send_line("4")
                    self._send_line(str(path))
                    self._send_line("5")
                elif phase == "main":
                    self._send_line("3")
                    self._send_line("4")
                    self._send_line(str(path))
                    self._send_line("5")
                else:
                    self._append_output("\nUpload Whitelist is available at the initial prompt or main menu. Finish the current prompt first.\n")

            self._choose_txt("Choose a TXT whitelist", selected)

        def on_close(self, *_args):
            self._closing = True
            if self.process and self.process.poll() is None:
                try:
                    self.process.terminate()
                    self.process.wait(timeout=1.5)
                except (OSError, subprocess.TimeoutExpired):
                    self.process.kill()
            if self.master_fd is not None:
                try:
                    os.close(self.master_fd)
                except OSError:
                    pass
                self.master_fd = None
            return False

    class SimpleApplication(Gtk.Application):
        def __init__(self):
            super().__init__(application_id="org.remaster.packageguard.simple.v114")
            self.window = None

        def do_activate(self):
            if self.window is None:
                self.window = SimpleTerminalWindow(self)
            self.window.present()

    return SimpleApplication().run([])


if __name__ == "__main__":
    raise SystemExit(main())
