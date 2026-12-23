import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import org.kde.kirigami.primitives as Kirigami
import org.kde.plasma.plasma5support as P5Support
import DionysOS
import "texts.js" as Texts

ApplicationWindow {
    id: window

    readonly property var t: Texts.forLanguage(Qt.locale().name)
    property var checks: []
    property var apps: []
    property var changed: ({}) // apps cut or opened while they run
    property bool failed: false
    readonly property bool safe: checks.length > 0 && checks.every(check => check.state === "good")

    function read() {
        shell.connectSource("athena check");
        shell.connectSource("athena list");
    }
    function change(app, cut) {
        if (Texts.safe(app.id)) {
            changed = Object.assign({}, changed, { [app.id]: app.count > 0 });
            shell.connectSource("athena " + (cut ? "cut " : "open ") + app.id);
        }
    }
    function close_(app) {
        if (Texts.safe(app.id)) {
            changed = Object.assign({}, changed, { [app.id]: false });
            shell.connectSource("flatpak kill " + app.id);
        }
    }

    title: t.title
    width: 760
    height: 680
    minimumWidth: 560
    minimumHeight: 420
    color: Theme.ground
    font.family: Theme.font
    visible: true

    P5Support.DataSource {
        id: shell
        engine: "executable"
        onNewData: (source, data) => {
            disconnectSource(source);
            const ok = data["exit code"] === 0;
            if (source === "athena check") {
                window.checks = Texts.checks(data.stdout);
            } else if (source === "athena list") {
                const next = Texts.apps(data.stdout);
                // The same list again would take the focus away from the row in use.
                if (JSON.stringify(next) !== JSON.stringify(window.apps)) {
                    window.apps = next;
                }
            } else {
                window.failed = !ok;
                window.read();
            }
        }
    }
    Timer { interval: 3000; running: window.active; repeat: true; triggeredOnStart: true; onTriggered: window.read() }

    component Line: Text {
        color: Theme.text
        font { family: Theme.font; pixelSize: 16 }
        elide: Text.ElideRight
    }

    Flickable {
        anchors { fill: parent; margins: 28; rightMargin: 14 }
        contentHeight: column.height
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        ColumnLayout {
            id: column
            width: parent.width - 14
            spacing: 12

            RowLayout {
                spacing: 18
                Layout.bottomMargin: 8
                Image { source: "file:///usr/share/dionysos/icons/athena.svg"; sourceSize: Qt.size(68, 68) }
                Column {
                    Line { text: window.safe ? window.t.good : window.t.title; font { pixelSize: 30; weight: Font.Bold } }
                    Line { text: window.t.greek; color: Theme.dim }
                }
            }
            GridLayout {
                Layout.fillWidth: true
                columns: width > 560 ? 2 : 1
                columnSpacing: 12
                rowSpacing: 12
                Repeater {
                    model: window.checks
                    Rectangle {
                        id: card
                        required property var modelData
                        readonly property var words: window.t.checks[modelData.name]
                        readonly property bool good: modelData.state === "good"
                        Layout.fillWidth: true
                        Layout.preferredWidth: 1
                        implicitHeight: 92
                        radius: 12
                        color: Theme.field
                        Rectangle {
                            x: 16; y: 18
                            width: 26; height: 26; radius: 13
                            color: card.good ? "#1E9E6A" : card.modelData.state === "bad" ? "#D9822B" : Theme.dim
                            Symbol { visible: card.good; anchors.centerIn: parent; width: 15; name: "check"; color: "white" }
                            Line { visible: !card.good; anchors.centerIn: parent; text: card.modelData.state === "bad" ? "!" : "?"; color: "white"; font.weight: Font.Bold }
                        }
                        Column {
                            anchors { left: parent.left; leftMargin: 56; right: parent.right; rightMargin: 14; top: parent.top; topMargin: 15 }
                            spacing: 2
                            Line { width: parent.width; text: card.words[card.modelData.state]; font { pixelSize: 18; weight: Font.Bold } }
                            Line {
                                width: parent.width
                                wrapMode: Text.WordWrap
                                maximumLineCount: 2
                                color: Theme.dim
                                text: card.modelData.state === "unknown" ? window.t.unknown
                                    : card.words[card.modelData.state + "More"] + (card.good ? "" : card.modelData.detail.replace(/,/g, ", "))
                            }
                        }
                    }
                }
            }
            Line { Layout.topMargin: 16; text: window.t.internet; font { pixelSize: 20; weight: Font.Bold } }
            Line { visible: window.apps.length === 0; text: window.t.none; color: Theme.dim }
            Line { visible: window.failed; text: window.t.failed; color: Theme.alert }
            Repeater {
                model: window.apps
                Rectangle {
                    id: row
                    required property var modelData
                    readonly property bool waiting: window.changed[modelData.id] === true && modelData.count > 0
                    Layout.fillWidth: true
                    implicitHeight: 64
                    radius: 12
                    color: Theme.field
                    RowLayout {
                        anchors { fill: parent; leftMargin: 14; rightMargin: 16 }
                        spacing: 14
                        Kirigami.Icon { implicitWidth: 36; implicitHeight: 36; source: row.modelData.icon || "application-x-executable"; fallback: "application-x-executable" }
                        Column {
                            Layout.fillWidth: true
                            Line { width: parent.width; text: row.modelData.name; font { pixelSize: 17; weight: Font.Bold } }
                            Line {
                                width: parent.width
                                color: Theme.dim
                                text: row.waiting ? window.t.later : row.modelData.count ? window.t.connections(row.modelData.count) : ""
                                visible: text !== ""
                                HoverHandler { id: over }
                                ToolTip.visible: over.hovered && row.modelData.addresses !== ""
                                ToolTip.text: row.modelData.addresses
                                ToolTip.delay: 400
                            }
                        }
                        Button { visible: row.waiting; text: window.t.close; onClicked: window.close_(row.modelData) }
                        Line { visible: !row.modelData.sandboxed; text: window.t.system; color: Theme.dim }
                        CheckBox {
                            visible: row.modelData.sandboxed
                            text: window.t.allowed
                            checked: !row.modelData.cut
                            onToggled: window.change(row.modelData, !checked)
                            Accessible.name: row.modelData.name + ", " + text
                        }
                    }
                }
            }
        }
    }
    Shortcut { sequences: [StandardKey.Close, "Escape"]; onActivated: window.close() }
}
