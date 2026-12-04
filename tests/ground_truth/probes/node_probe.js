// Runtime probe for the Node case (runs inside the container). Prints one JSON line.
const fs = require("fs"), tls = require("tls"), path = require("path");
const crypto = require("crypto");
const features = new Set((process.argv[2] || "hash,tls").split(","));
const CRYPTO_RE = /(\/lib(ssl|crypto|sodium|gnutls|gcrypt|nettle|hogweed|mbedcrypto|wolfssl)[^/]*\.so|\/[^/]*\.node$)/;
const out = { node: { version: process.versions.node, openssl: process.versions.openssl, execPath: fs.realpathSync(process.execPath) }, features: [...features].sort() };
(async () => {
  if (features.has("hash")) out.hash = { sha256: crypto.createHash("sha256").update("ground-truth").digest("hex") };
  if (features.has("tls")) {
    const opt = { key: fs.readFileSync("/gt/test_key.pem"), cert: fs.readFileSync("/gt/test_cert.pem") };
    const server = tls.createServer(opt, (s) => s.on("data", (d) => s.end(d)));
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    out.tls_loopback = await new Promise((res, rej) => {
      const c = tls.connect({ host: "127.0.0.1", port: server.address().port, ca: opt.cert, servername: "localhost" }, () => {
        c.write("ping");
      });
      c.on("data", (d) => { res({ echo_ok: d.toString() === "ping", version: c.getProtocol(), cipher: c.getCipher().name }); c.end(); });
      c.on("error", rej);
    });
    server.close();
  }
  if (features.has("bcryptjs")) {
    const b = require("/app/node_modules/bcryptjs");
    const h = b.hashSync("pw", 4);
    out.bcryptjs = { version: require("/app/node_modules/bcryptjs/package.json").version, ok: b.compareSync("pw", h), pure_js: true };
  }
  out.mapped = [...new Set(fs.readFileSync("/proc/self/maps", "utf8").split("\n").map((l) => l.split(/\s+/, 6)[5]).filter((p) => p && p.startsWith("/") && CRYPTO_RE.test(p)).map((p) => fs.realpathSync(p)))].sort();
  console.log(JSON.stringify(out));
})();
