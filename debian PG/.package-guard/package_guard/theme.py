from __future__ import annotations

from pathlib import Path


def install_theme(Gtk, Gdk):
    """Install the shared SoftHub/RepoDesk-inspired GTK stylesheet."""
    display = Gdk.Display.get_default()
    if display is None:
        return None
    provider = Gtk.CssProvider()
    stylesheet = Path(__file__).with_name("styles.css")
    provider.load_from_path(str(stylesheet))
    Gtk.StyleContext.add_provider_for_display(
        display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )
    return provider
