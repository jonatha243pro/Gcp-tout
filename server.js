const http = require("http");
const net = require("net");
const fs = require("fs");
const crypto = require("crypto");
const XRAY = {
    "/JONATHAN_TROJAN": 10001,
    "/JONATHAN_VLESS": 10002,
    "/JONATHAN_VMESS": 10003
};

// ===== Panel : https://HOTE/panel (utilisateur jonathan) =====
const PASSWORD = process.env.PANEL_PASSWORD || "";
const hash = s => crypto.createHash("sha256").update(s).digest();
const same = (a, b) => crypto.timingSafeEqual(hash(a), hash(b));
const sign = t => crypto.createHmac("sha256", PASSWORD).update(t).digest("hex");

function allowed(req) {
    const [, end, sig] = /(?:^|; )panel=(\d+)\.([a-f0-9]+)/.exec(req.headers.cookie || "") || [];
    return Boolean(end) && Number(end) > Date.now() && same(sig, sign(end));
}

function loginPage(error) {
    return `<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Connexion</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;min-height:100vh;display:grid;place-items:center;padding:20px;
background:linear-gradient(135deg,#4f46e5,#0ea5e9)}
form{width:100%;max-width:360px;background:#fff;border-radius:28px;padding:30px 22px;text-align:center;box-shadow:0 25px 60px #0004}
.logo{width:72px;height:72px;line-height:72px;margin:auto;border-radius:22px;color:#fff;font-size:36px;font-weight:900;
background:linear-gradient(135deg,#4f46e5,#0ea5e9)}
h1{font-size:23px;margin:14px 0 4px;color:#0f172a}
p{color:#64748b;font-size:14px;margin-bottom:20px}
.error{color:#dc2626;background:#fee2e2;border-radius:12px;padding:10px;margin-bottom:14px}
input{width:100%;border:2px solid #e2e8f0;border-radius:14px;padding:14px;font-size:16px;margin-bottom:12px;outline:0}
input:focus{border-color:#4f46e5}
button{width:100%;border:0;border-radius:14px;padding:15px;font-size:16px;font-weight:800;color:#fff;
background:linear-gradient(135deg,#4f46e5,#0ea5e9)}
</style>
<form method="post" action="/panel">
<div class="logo">J</div><h1>Jonathan VPN</h1><p>Connecte-toi à ton panel</p>
${error ? '<p class="error">Identifiant ou mot de passe incorrect</p>' : ""}
<input name="user" placeholder="Identifiant" autocapitalize="none" autocomplete="username" required>
<input name="password" type="password" placeholder="Mot de passe" autocomplete="current-password" required>
<button>Se connecter</button></form>`;
}

function send(res, status, html) {
    res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(html);
}

function links(host) {
    const items = [
        ["SSH", `${host}:443@jonathan:${process.env.SSH_PASSWORD}`],
        ["SSH payload", `GET / HTTP/1.1[crlf]Host: ${host}[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]`]
    ];
    for (const i of JSON.parse(fs.readFileSync("/tmp/xray.json")).inbounds) {
        const path = i.streamSettings.wsSettings.path;
        const client = i.settings.clients[0];
        const q = `type=ws&security=tls&path=${encodeURIComponent(path)}&host=${host}&sni=${host}&alpn=http%2F1.1&fp=chrome`;
        if (i.protocol === "vless")
            items.push(["VLESS", `vless://${client.id}@${host}:443?encryption=none&${q}#Jonathan-VLESS`]);
        if (i.protocol === "trojan")
            items.push(["TROJAN", `trojan://${client.password}@${host}:443?${q}#Jonathan-TROJAN`]);
        if (i.protocol === "vmess")
            items.push(["VMESS", "vmess://" + Buffer.from(JSON.stringify({ v: "2", ps: "Jonathan-VMESS", add: host,
                port: "443", id: client.id, aid: "0", scy: "auto", net: "ws", type: "none", host, path,
                tls: "tls", sni: host, alpn: "http/1.1", fp: "chrome" })).toString("base64")]);
    }
    return items;
}

const escape = s => s.replace(/[&<>"]/g, c => "&#" + c.charCodeAt(0) + ";");

const server = http.createServer((req, res) => {
    if (req.url === "/panel/logout" && req.method === "POST") {
        res.writeHead(303, { Location: "/panel", "Set-Cookie": "panel=; Path=/panel; Max-Age=0; HttpOnly; Secure; SameSite=Strict" });
        return res.end();
    }
    if (req.url !== "/panel" || PASSWORD.length < 12) return res.end("OK\n");
    const host = String(req.headers.host).replace(/[^a-zA-Z0-9.-]/g, "");
    if (req.method !== "POST")
        return send(res, 200, allowed(req) ? page(host) : loginPage(false));

    let body = "";
    req.on("data", part => { body += part; if (body.length > 2000) req.destroy(); });
    req.on("end", () => {
        const form = new URLSearchParams(body);
        const ok = same(form.get("user") || "", "jonathan") & same(form.get("password") || "", PASSWORD);
        if (!ok) return setTimeout(() => send(res, 401, loginPage(true)), 1500);
        const end = String(Date.now() + 12 * 3600 * 1000);
        res.writeHead(303, { Location: "/panel",
            "Set-Cookie": `panel=${end}.${sign(end)}; Path=/panel; Max-Age=43200; HttpOnly; Secure; SameSite=Strict` });
        res.end();
    });
});

function qr(value) {
    try {
        const svg = require("child_process").execFileSync("qrencode", ["-t", "SVG", "-o", "-"], { input: value }).toString();
        return `<details><summary>📷 Afficher le QR code</summary><div class="qr">${svg.slice(svg.indexOf("<svg"))}</div></details>`;
    } catch (e) { return ""; }
}

function page(host) {
    const list = links(host);
    const find = n => (list.find(x => x[0] === n) || [])[1];
    const row = (label, value, secret) => `<button class="row" data-v="${escape(value)}">
<small>${label}</small><span class="${secret ? "secret" : ""}">${escape(value)}</span><i>⧉</i></button>`;
    const tabs = [];
    const add = (name, color, rows, value) => tabs.push({ name, color, html: `${rows}
<button class="main" data-v="${escape(value)}">Copier la configuration</button>
${name === "SSH" ? "" : qr(value)}
<details><summary>Voir le lien complet</summary><p>${escape(value)}</p></details>` });

    if (find("SSH"))
        add("SSH", "#34d399", row("Hôte / SNI", host) + row("Port", "443") + row("Utilisateur", "jonathan") +
            row("Mot de passe", process.env.SSH_PASSWORD, true) + row("Payload", find("SSH payload")), find("SSH"));
    for (const i of JSON.parse(fs.readFileSync("/tmp/xray.json")).inbounds) {
        const name = i.protocol.toUpperCase(), c = i.settings.clients[0];
        const color = { VLESS: "#60a5fa", VMESS: "#c084fc", TROJAN: "#fb923c" }[name];
        add(name, color, row("Adresse / Host / SNI", host) + row("Port", "443") +
            row(c.password ? "Mot de passe" : "UUID", c.password || c.id, true) +
            row("Path", i.streamSettings.wsSettings.path) + row("Réseau", "ws + TLS"), find(name));
    }
    const banner = fs.existsSync("/etc/ssh/banner.txt") ? fs.readFileSync("/etc/ssh/banner.txt", "utf8") : "";

    return `<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Jonathan VPN</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;background:#f1f5f9;color:#0f172a;padding-bottom:30px}
.top{background:linear-gradient(135deg,#4f46e5,#0ea5e9);color:#fff;text-align:center;padding:30px 16px 62px;border-radius:0 0 32px 32px}
.logo{width:64px;height:64px;line-height:64px;margin:auto;border-radius:20px;background:#fff;color:#4f46e5;font-size:32px;font-weight:900}
h1{font-size:24px;margin:12px 0 8px}
.pill{display:inline-block;background:#ffffff2e;border-radius:20px;padding:6px 14px;font-size:13px}
.pill:before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;background:#4ade80;margin-right:8px}
main{max-width:520px;margin:-40px auto 0;padding:0 14px}
.card{background:#fff;border-radius:22px;padding:16px;margin-bottom:14px;box-shadow:0 10px 30px #0f172a1a}
.msg{background:#0f172a;color:#fff;text-align:center;line-height:1.7}
.msg p,.msg h2{margin:2px 0}
nav{display:flex;gap:6px;background:#fff;border-radius:18px;padding:6px;margin-bottom:14px;box-shadow:0 10px 30px #0f172a1a}
nav button{flex:1;border:0;background:none;border-radius:13px;padding:11px 0;font-weight:700;color:#64748b}
nav button.on{background:#0f172a;color:var(--c)}
section{display:none}section.on{display:block}
.row{display:grid;grid-template-columns:1fr auto;width:100%;text-align:left;border:0;background:none;border-bottom:1px solid #e2e8f0;padding:11px 2px;color:inherit}
.row small{grid-column:1;color:#64748b;font-size:12px}
.row span{grid-column:1;font-size:15px;font-weight:600;word-break:break-all}
.row i{grid-column:2;grid-row:1/3;align-self:center;font-style:normal;color:#94a3b8;font-size:20px;padding-left:10px}
.secret{filter:blur(6px)}.show .secret{filter:none}
.main,.eye{width:100%;border:0;border-radius:16px;padding:15px;font-weight:800;font-size:15px;margin-top:14px}
.main{background:linear-gradient(135deg,#4f46e5,#0ea5e9);color:#fff}
.eye{background:#e2e8f0;color:#0f172a;margin:0 0 14px}
details{margin-top:12px;font-size:13px;color:#64748b}details p{margin-top:8px;word-break:break-all;font-family:monospace}
.tools{display:flex;gap:10px;margin-bottom:14px}
.tools button{flex:1;border:0;border-radius:16px;padding:14px;font-weight:800;background:#0f172a;color:#fff}
.out{width:100%;border:2px solid #fecaca;background:#fff;color:#dc2626;border-radius:16px;padding:14px;font-weight:800}
.qr{text-align:center;padding-top:12px}.qr svg{width:100%;max-width:280px;height:auto}
#toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#0f172a;color:#fff;padding:12px 22px;border-radius:30px;opacity:0;transition:.3s;pointer-events:none;white-space:nowrap}
#toast.on{opacity:1}
</style>
<div class="top"><div class="logo">J</div><h1>Jonathan VPN</h1><span class="pill">En ligne · Serveur GCP</span></div>
<main>
<div class="card msg">${banner}</div>
<nav>${tabs.map((t, n) => `<button style="--c:${t.color}" class="${n ? "" : "on"}">${t.name}</button>`).join("")}</nav>
<div class="tools"><button id="ping">⚡ Tester le ping</button>
<button data-v="${escape(list.filter(x => /:\/\//.test(x[1]) && !x[0].startsWith("SSH")).map(x => x[1]).join("\n"))}">📋 Tout copier</button></div>
<button class="eye">👁 Afficher / masquer les mots de passe</button>
${tabs.map((t, n) => `<section class="card ${n ? "" : "on"}">${t.html}</section>`).join("")}
<form method="post" action="/panel/logout"><button class="out">🚪 Se déconnecter</button></form>
</main><div id="toast">Copié ✓</div>
<script>
const all = q => document.querySelectorAll(q);
all("nav button").forEach((b, n) => b.onclick = () => {
    all("nav button").forEach(x => x.classList.toggle("on", x === b));
    all("section").forEach((s, i) => s.classList.toggle("on", i === n));
});
document.querySelector(".eye").onclick = () => document.body.classList.toggle("show");
all("[data-v]").forEach(b => b.onclick = async () => {
    const toast = document.getElementById("toast");
    try { await navigator.clipboard.writeText(b.dataset.v); toast.textContent = "Copié ✓"; }
    catch (e) { toast.textContent = "Copie impossible"; }
    toast.classList.add("on");
    setTimeout(() => toast.classList.remove("on"), 1400);
});
document.getElementById("ping").onclick = async e => {
    const b = e.currentTarget, times = [];
    b.textContent = "Test…";
    try {
        for (let n = 0; n < 4; n++) {
            const start = performance.now();
            await fetch("/ping?" + Date.now(), { cache: "no-store" });
            times.push(performance.now() - start);
        }
        b.textContent = "⚡ " + Math.round(Math.min(...times.slice(1))) + " ms";
    } catch (err) { b.textContent = "⚡ Échec"; }
};
</script>`;
}

// ===== Relais SSH et Xray =====
server.on("upgrade", (req, socket, head) => {
    const xrayPort = XRAY[req.url.split("?")[0]];
    const target = net.connect(xrayPort || 2022, "127.0.0.1", () => {
        if (xrayPort) {
            let raw = `GET ${req.url} HTTP/1.1\r\n`;
            for (let i = 0; i < req.rawHeaders.length; i += 2)
                raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
            target.write(raw + "\r\n");
        } else {
            socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
        }
        if (head.length) target.write(head);
        socket.pipe(target);
        target.pipe(socket);
    });
    target.on("error", () => socket.destroy());
    socket.on("error", () => target.destroy());
    target.on("close", () => socket.destroy());
    socket.on("close", () => target.destroy());
});

server.listen(Number(process.env.PORT || 8080), "0.0.0.0");
