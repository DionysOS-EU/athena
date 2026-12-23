.pragma library

const en = {
    title: "Security", greek: "Athena",
    good: "This PC is protected", bad: "To improve", unknown: "Not checked",
    checks: {
        system: { good: "System locked", bad: "System open to changes", unknown: "System", goodMore: "No program can change it.", badMore: "A program with your password can change it." },
        doors: { good: "No open door", bad: "Open door", unknown: "Network", goodMore: "No program here waits for connections from the network.", badMore: "Programs here accept connections from the network: " },
        disk: { good: "Disk encrypted", bad: "Disk not encrypted", unknown: "Disk", goodMore: "Without your password, a thief reads nothing.", badMore: "A thief could read your files." },
        boot: { good: "Secure start", bad: "Start not checked", unknown: "Start", goodMore: "The PC starts only signed systems.", badMore: "The PC starts any system." },
    },
    internet: "Apps that use the Internet", none: "None right now",
    connections: count => count === 1 ? "1 connection" : count + " connections",
    system: "Part of the system", allowed: "Internet", later: "At its next opening", close: "Close it now",
    failed: "That did not work.",
};
const fr = {
    title: "Sécurité", greek: "Athéna",
    good: "Ce PC est protégé", bad: "À améliorer", unknown: "Non vérifié",
    checks: {
        system: { good: "Système verrouillé", bad: "Système modifiable", unknown: "Système", goodMore: "Aucun programme ne peut le modifier.", badMore: "Un programme qui a votre mot de passe peut le modifier." },
        doors: { good: "Aucune porte ouverte", bad: "Porte ouverte", unknown: "Réseau", goodMore: "Aucun programme n'attend de connexion du réseau.", badMore: "Des programmes acceptent des connexions du réseau : " },
        disk: { good: "Disque chiffré", bad: "Disque non chiffré", unknown: "Disque", goodMore: "Sans votre mot de passe, un voleur ne lit rien.", badMore: "Un voleur pourrait lire vos fichiers." },
        boot: { good: "Démarrage sécurisé", bad: "Démarrage non vérifié", unknown: "Démarrage", goodMore: "Le PC ne démarre que des systèmes signés.", badMore: "Le PC démarre n'importe quel système." },
    },
    internet: "Applications qui utilisent Internet", none: "Aucune en ce moment",
    connections: count => count === 1 ? "1 connexion" : count + " connexions",
    system: "Fait partie du système", allowed: "Internet", later: "À sa prochaine ouverture", close: "La fermer maintenant",
    failed: "Cela n'a pas marché.",
};

function forLanguage(name) {
    return name.startsWith("fr") ? fr : en;
}

// The lines of `athena list`.
function apps(output) {
    return output.split("\n").filter(Boolean).map(line => {
        const [id, name, icon, count, addresses, kind, state] = line.split("\t");
        return { id, name, icon, count: Number(count), addresses: addresses.replace(/,/g, "\n"), sandboxed: kind === "flatpak", cut: state === "cut" };
    });
}

// The lines of `athena check`.
function checks(output) {
    return output.split("\n").filter(Boolean).map(line => {
        const [name, state, detail] = line.split("\t");
        return { name, state, detail };
    });
}

// Goes into a command: letters, digits, and the signs of an app's identifier only.
function safe(id) {
    return /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(id);
}
