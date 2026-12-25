const http = require("http");
const net = require("net");
const XRAY = {
    "/JONATHAN_TROJAN": 10001,
    "/JONATHAN_VLESS": 10002,
    "/JONATHAN_VMESS": 10003
};
const server = http.createServer((req, res) => res.end("OK\n"));

server.on("upgrade", (req, socket, head) => {
    const port = XRAY[req.url.split("?")[0]];
    const target = net.connect(port || 2022, "127.0.0.1", () => {
        if (port) {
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
