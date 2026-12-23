# AGENTS.md

This tool belongs to DionysOS, a European desktop system for people who leave Windows. Its window uses the interface pieces of DionysOS (`import DionysOS`, in the main repository).

- Rust with the standard library only. No crate, no `unsafe`, no telemetry, no network call that the README does not list.
- The interface is a QML window (Qt 6.8, `import QtQuick`, `import QtQuick.Controls`), run by `qml6`. Argo has no QML: it writes an HTML page.
- Texts for the user: very short, plain words, French and English. No Linux jargon, no command to type.
- Write `DionysOS` exactly. The project is European. No Microsoft logo or icon. Never promise that every program works.
- Never invent a result or a figure. A comment explains a reason, never what the code does.
- Delegated agents edit files only: no git command.
- Commits are signed off (`git commit -s`), with an address ending in `users.noreply.github.com`.
