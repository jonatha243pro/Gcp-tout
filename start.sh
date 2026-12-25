const http = require("http");
const net = require("net");
const fs = require("fs");
const crypto = require("crypto");

const XRAY = {
    "/JONATHAN_TROJAN": 10001,
    "/JONATHAN_VLESS": 10002,
    "/JONATHAN_VMESS": 10003
};

// ===== Panel : /panel (utilisateur jonathan) =====
const PASSWORD = process.env.PANEL_PASSWORD || "";
const hash = s => crypto.createHash("sha256").update(s).digest();
const allowed = req => crypto.timingSafeEqual(hash(req.headers.authorization || ""),
    hash("Basic " + Buffer.from("jonathan:" + PASSWORD).toString("base64")));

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
    if (req.url !== "/panel" || PASSWORD.length < 12) return res.end("OK\n");
    if (!allowed(req)) {
        res.writeHead(401, { "WWW-Authenticate": 'Basic realm="panel"' });
        return setTimeout(() => res.end("Acces refuse\n"), 1000);
    }
    const host = String(req.headers.host).replace(/[^a-zA-Z0-9.-]/g, "");
    const colors = { "SSH": "#22c55e", "SSH payload": "#14b8a6", "TROJAN": "#f97316", "VLESS": "#3b82f6", "VMESS": "#a855f7" };
    const cards = links(host).map(([name, value]) => `<section style="--c:${colors[name]}">
<header><b>${name}</b><button>Copier</button></header>
<textarea readonly rows="3">${escape(value)}</textarea></section>`).join("");
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(`<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Jonathan VPN</title>
<style>
*{box-sizing:border-box;margin:0}
body{font-family:system-ui,sans-serif;color:#e5e7eb;padding:16px;min-height:100vh;
background:radial-gradient(circle at top,#1e293b,#020617 70%) fixed}
main{max-width:520px;margin:auto}
h1{text-align:center;font-size:30px;letter-spacing:2px;margin:12px 0 4px;color:#22c55e}
.status{text-align:center;font-size:13px;color:#94a3b8;margin-bottom:20px;word-break:break-all}
.status i{display:inline-block;width:9px;height:9px;border-radius:50%;background:#22c55e;
box-shadow:0 0 10px #22c55e;margin-right:6px}
section{background:#0f172acc;border:1px solid #334155;border-left:4px solid var(--c);
border-radius:14px;padding:14px;margin-bottom:14px;box-shadow:0 8px 20px #0006}
header{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
header b{color:var(--c);letter-spacing:1px}
button{background:var(--c);color:#fff;border:0;border-radius:20px;padding:9px 20px;font-weight:700}
button:active{transform:scale(.94)}
textarea{width:100%;background:#020617;color:#cbd5e1;border:1px solid #1e293b;border-radius:10px;
padding:10px;font:12px/1.5 monospace;resize:none;word-break:break-all}
footer{text-align:center;color:#64748b;font-size:12px;padding:8px}
</style>
<main><h1>JONATHAN VPN</h1><p class="status"><i></i>En ligne · ${host}</p>
<section style="--c:#eab308;text-align:center">${fs.existsSync("/etc/ssh/banner.txt") ? fs.readFileSync("/etc/ssh/banner.txt", "utf8") : ""}</section>
${cards}<footer>Serveur GCP · accès privé</footer></main>
<script>
document.querySelectorAll("button").forEach(b => b.onclick = async () => {
    const t = b.closest("section").querySelector("textarea");
    try { await navigator.clipboard.writeText(t.value); b.textContent = "Copié ✓"; }
    catch (e) { t.select(); b.textContent = "Sélectionné"; }
    setTimeout(() => b.textContent = "Copier", 1500);
});
</script>`);
});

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
