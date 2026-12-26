// Ajouts au panel : anti-essais, icône, statistiques, thème sombre
const http = require("http");
const crypto = require("crypto");
const PASSWORD = process.env.PANEL_PASSWORD || "";
const tries = new Map();
const active = { SSH: 0, TROJAN: 0, VLESS: 0, VMESS: 0 };
const started = Date.now();

function logged(req) {
    const [, end, sig] = /(?:^|; )panel=(\d+)\.([a-f0-9]+)/.exec(req.headers.cookie || "") || [];
    if (!end || Number(end) < Date.now() || PASSWORD.length < 12) return false;
    const good = crypto.createHmac("sha256", PASSWORD).update(end).digest("hex");
    return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
}

const icon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" fill="#4f46e5"/><text x="256" y="360" font-size="300" font-family="sans-serif" font-weight="900" text-anchor="middle" fill="#fff">J</text></svg>`;
const manifest = JSON.stringify({ name: "Jonathan VPN", short_name: "Jonathan", start_url: "/panel", display: "standalone",
    background_color: "#4f46e5", theme_color: "#4f46e5", icons: [{ src: "/panel/icon.svg", sizes: "any", type: "image/svg+xml" }] });

const extra = `<link rel="manifest" href="/panel/manifest.json"><meta name="theme-color" content="#4f46e5">
<style>
.dark{background:#020617;color:#e2e8f0}
.dark .card,.dark nav,.dark .out{background:#0f172a;box-shadow:none}
.dark .row{border-color:#1e293b}.dark .eye{background:#1e293b;color:#e2e8f0}
.dark nav button.on,.dark .tools button{background:#1e293b}
</style>
<script>
(() => {
    const main = document.querySelector("main");
    const card = document.createElement("div");
    card.className = "card";
    card.textContent = "Chargement…";
    main.insertBefore(card, main.querySelector("nav"));
    const theme = document.createElement("button");
    theme.className = "eye";
    theme.textContent = "🌓 Thème clair / sombre";
    main.insertBefore(theme, main.querySelector(".eye"));
    try { if (localStorage.theme === "dark") document.body.classList.add("dark"); } catch (e) {}
    theme.onclick = () => {
        const dark = document.body.classList.toggle("dark");
        try { localStorage.theme = dark ? "dark" : "light"; } catch (e) {}
    };
    async function refresh() {
        if (document.hidden) return;
        try {
            const s = await (await fetch("/panel/stats", { cache: "no-store" })).json();
            const h = Math.floor(s.uptime / 3600), m = Math.floor(s.uptime / 60) % 60;
            card.textContent = "⏱ En marche depuis " + h + " h " + m + " min · Connexions : " +
                Object.entries(s.active).map(x => x.join(" ")).join(" · ");
        } catch (e) { card.textContent = "Statistiques indisponibles"; }
    }
    refresh();
    setInterval(refresh, 10000);
})();
</script>`;

const createServer = http.createServer;
http.createServer = handler => {
    const server = createServer((req, res) => {
        const reply = (status, type, body) => { res.writeHead(status, { "Content-Type": type }); res.end(body); };
        if (req.url === "/panel/manifest.json") return reply(200, "application/manifest+json", manifest);
        if (req.url === "/panel/icon.svg") return reply(200, "image/svg+xml", icon);
        if (req.url === "/panel/stats") {
            if (!logged(req)) return reply(401, "text/plain", "non");
            return reply(200, "application/json", JSON.stringify({ uptime: (Date.now() - started) / 1000, active }));
        }
        // 5 essais de connexion, puis blocage de 15 minutes par adresse IP
        if (req.url === "/panel" && req.method === "POST") {
            const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress).split(",").pop().trim();
            const t = tries.get(ip);
            const entry = t && t.until > Date.now() ? t : { n: 0, until: Date.now() + 15 * 60000 };
            if (entry.n >= 5) return reply(429, "text/plain; charset=utf-8", "Trop d'essais. Réessaie dans 15 minutes.");
            if (tries.size > 1000) tries.clear();
            entry.n++;
            tries.set(ip, entry);
            const writeHead = res.writeHead.bind(res);
            res.writeHead = (status, ...rest) => { if (status === 303) tries.delete(ip); return writeHead(status, ...rest); };
        }
        const end = res.end.bind(res);
        res.end = (data, ...rest) => end(typeof data === "string" && data.includes('id="toast"') ? data + extra : data, ...rest);
        handler(req, res);
    });
    server.on("upgrade", (req, socket) => {
        const match = /^\/JONATHAN_(TROJAN|VLESS|VMESS)/.exec(req.url);
        const name = match ? match[1] : "SSH";
        active[name]++;
        socket.once("close", () => active[name]--);
    });
    return server;
};
