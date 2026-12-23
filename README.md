<img src="https://raw.githubusercontent.com/DionysOS-EU/branding/main/icons/athena.png" width="96" alt="">

# Athena

**The security tool of [DionysOS](https://github.com/DionysOS-EU/DionysOS).** It says what is protected, and which apps use the Internet.

State: first version, shown as "Security" in DionysOS 58.

## What it shows

- Whether the system is locked, the disk encrypted, and the start checked, and whether a program waits for connections from the network. What cannot be read is shown as "not checked", never as good.
- The apps that use the Internet now, with their addresses.
- One switch per app of the store to cut its Internet access. It applies the next time the app opens.

## What it does not do

- It cannot see what is inside encrypted traffic or inspect packet contents.
- It does not cut system programs. Only Flatpak apps can be cut.
- Remote addresses are IP addresses, not domain names.
- It does not record connections that open and close between refreshes.
- It does not guarantee that every program works when its Internet access is cut.

## Why there is no privileged service

Athena runs as the normal user, without root privileges or a background daemon. It reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`, and `/proc/PID/fd` for processes the user can read, then matches each process to a Flatpak scope, systemd app unit, or command name. To cut or restore Internet access for a Flatpak app, it edits `~/.local/share/flatpak/overrides/ID` directly (`[Context]`, key `shared`, value `!network;`), leaving every other line untouched.

## Usage

Command-line tool (Rust, standard library only, no network call, no telemetry). It works on any Linux system:

- `athena check`: one line per check (`system`, `doors`, `disk`, `boot`), then `good`, `bad`, or `unknown`, then a detail.
- `athena list`: one line per app (`id`, `name`, `icon`, connections, first five addresses, `flatpak` or `system`, `cut` or `open`).
- `athena cut ID` and `athena open ID`: cut or restore the Internet access of a Flatpak app.
- `athena watch SECONDS`: prints the list again when it changes.

The window (`qml6 ui/Main.qml`) uses the interface pieces of DionysOS (`import DionysOS`).

## Tests

`cargo test`

## License

EUPL-1.2
