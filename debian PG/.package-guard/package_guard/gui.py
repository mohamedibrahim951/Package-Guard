from __future__ import annotations

import sys
import threading


def main() -> int:
    try:
        import gi
        gi.require_version("Gtk", "4.0")
        from gi.repository import Gtk, GLib
    except (ImportError, ValueError) as exc:
        print("GUI Mode requires GTK 4 Python bindings. Run ./install.sh first.", file=sys.stderr)
        print(f"Missing module: {exc}", file=sys.stderr)
        return 1

    from .core import load_database
    from .network import choose_initial_root
    from .network_window import PackageGuardWindow

    class PackageGuardGuiApplication(Gtk.Application):
        def __init__(self):
            # A fresh id prevents a running older GUI process from receiving this launch.
            super().__init__(application_id="org.remaster.packageguard.network.v115")
            self.loading_window = None
            self.main_window = None
            self._loading = False
            self._load_generation = 0

        def do_activate(self):
            if self.main_window is not None:
                self.main_window.present()
                return
            if self.loading_window is not None:
                self.loading_window.present()
                return
            self._create_loading_window()
            self._start_database_load()

        def _create_loading_window(self):
            window = Gtk.ApplicationWindow(application=self, title="Package Guard | Loading")
            window.set_default_size(440, 190)
            window.set_resizable(False)
            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
            outer.set_margin_top(24)
            outer.set_margin_bottom(24)
            outer.set_margin_start(28)
            outer.set_margin_end(28)
            title = Gtk.Label(label="Package Guard")
            title.add_css_class("title-2")
            detail = Gtk.Label(label="Reading the complete installed package database…")
            detail.set_wrap(True)
            detail.add_css_class("dim-label")
            spinner = Gtk.Spinner()
            spinner.start()
            outer.append(title)
            outer.append(detail)
            outer.append(spinner)
            window.set_child(outer)
            window.present()
            self.loading_window = window
            self.loading_detail = detail
            self.loading_spinner = spinner

        def _start_database_load(self):
            if self._loading:
                return
            self._loading = True
            self._load_generation += 1
            generation = self._load_generation

            def worker():
                try:
                    database = load_database()
                    reverse = {}
                    for relationship in database.relationships:
                        reverse.setdefault(relationship.target, []).append(relationship)
                    for relationships in reverse.values():
                        relationships.sort(key=lambda item: (item.kind, item.source))
                    initial_root = choose_initial_root(database) or ""
                    GLib.idle_add(self._database_loaded, generation, database, reverse, initial_root, None)
                except Exception as exc:
                    GLib.idle_add(self._database_loaded, generation, None, None, "", str(exc))

            threading.Thread(target=worker, daemon=True).start()

        def _database_loaded(self, generation, database, reverse, initial_root, error):
            if generation != self._load_generation:
                return GLib.SOURCE_REMOVE
            self._loading = False
            if error:
                self.loading_spinner.stop()
                self.loading_detail.set_text(f"Could not read the installed package database:\n{error}")
                retry = Gtk.Button(label="Try again")
                retry.add_css_class("suggested-action")
                retry.connect("clicked", lambda *_: self._retry_database_load())
                parent = self.loading_window.get_child()
                parent.append(retry)
                return GLib.SOURCE_REMOVE
            self.main_window = PackageGuardWindow(self, database, initial_root, reverse)
            self.main_window.present()
            if self.loading_window is not None:
                self.loading_window.destroy()
                self.loading_window = None
            return GLib.SOURCE_REMOVE

        def _retry_database_load(self):
            child = self.loading_window.get_child()
            while child.get_last_child() is not None:
                last = child.get_last_child()
                if last is self.loading_spinner:
                    break
                child.remove(last)
            self.loading_detail.set_text("Reading the complete installed package database…")
            self.loading_spinner.start()
            self._start_database_load()

    app = PackageGuardGuiApplication()
    return app.run([])


if __name__ == "__main__":
    raise SystemExit(main())
