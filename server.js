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
    const cards = links(host).map(([name, value]) => `<h3>${name}</h3>
<textarea readonly rows="4" style="width:100%">${escape(value)}</textarea>
<button onclick="navigator.clipboard.writeText(this.previousElementSibling.value);this.textContent='Copié ✅'">Copier</button>`);
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Jonathan VPN</title><body style="font-family:sans-serif;background:#111;color:#eee;padding:12px">
<h2 style="color:#0f0">JONATHAN VPN</h2>${cards.join("")}`);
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
