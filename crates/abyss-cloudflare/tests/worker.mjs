// Exercise the compiled WebAssembly with a local-only Node API.
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createPrivateKey, createPublicKey, X509Certificate } from "node:crypto";
import { globSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { Miniflare, Response } from "miniflare";

const origin = "https://panel.example.org";

function fixture(name) {
  return JSON.parse(readFileSync(new URL(`../../../protocol/v1/testdata/${name}.json`, import.meta.url)));
}

function options(panel, more) {
  const modules = {};
  for (const file of globSync("build/**/*.{js,wasm}")) {
    if (file.endsWith(".wasm")) {
      modules[file] = { type: "wasm", contents: readFileSync(file) };
    } else {
      modules[file] = { type: "esm", contents: readFileSync(file, "utf8") };
    }
  }
  return {
    cf: false,
    ...more,
    workers: [{
      config: {
        name: "abyss-cloudflare",
        compatibilityDate: "2026-12-01",
        manifest: { mainModule: "build/index.js", modulesRoot: process.cwd(), modules },
        env: {
          ABYSS_PANEL: { type: "text", value: origin },
          ABYSS_BEARER: { type: "text", value: "test-machine" },
          ABYSS_RELAY: { type: "durable-object", worker: "abyss-cloudflare", exportName: "RelayObject" },
        },
        exports: { RelayObject: { type: "durable-object", storage: "sqlite" } },
      },
      dev: { outboundService: { type: "fetcher", handler: panel } },
    }],
  };
}

test("Edge in workerd", async (t) => {
  const snapshot = fixture("config.edge");
  const reply = fixture("link-answer.app");
  const host = snapshot.node.edge.hosts[0];
  const url = `https://${host}/s/test`;
  const requests = [];
  let redirect = false;
  let limited = false;
  async function panel(req) {
    const body = req.method === "POST" ? await req.json() : null;
    requests.push({ body });
    assert.equal(req.headers.get("authorization"), "Bearer test-machine");
    if (limited) return new Response(null, { status: 429, headers: { "retry-after": "120" } });
    if (req.url === `${origin}/api/node/v1/config`) {
      assert.equal(req.method, "GET");
      return Response.json(snapshot);
    }
    if (req.url === `${origin}/api/node/v1/report`) {
      return new Response(null, { status: 204 });
    }
    assert.equal(req.url, `${origin}/api/node/v1/links`);
    if (redirect) return Response.redirect("https://other.example.org/", 307);
    return Response.json(reply);
  }

  const mf = new Miniflare(options(panel, { upstream: `https://${host}` }));
  t.after(() => mf.dispose());
  const worker = await mf.getWorker();
  const headers = { "cf-connecting-ip": "203.0.113.77", cookie: "private" };
  const fetch = (url, method = "GET") => mf.dispatchFetch(url, { method, headers });

  assert.equal((await fetch(url, "POST")).status, 405);
  assert.equal((await fetch(url + "/invalid/extra")).status, 404);
  assert.equal(requests.length, 0);
  const response = await fetch(url + "?ignore=1");
  assert.equal(response.status, 200);
  assert.equal(await response.text(), reply.body);
  assert.equal(response.headers.get("cache-control"), "private, no-store");
  assert.equal(requests.length, 2);
  const link = requests.at(-1).body;
  assert.equal(link.host, host);
  assert.equal(link.path, "/s/test");
  assert.equal(link.method, "GET");
  assert.equal(link.client, "203.0.113.77");
  assert.ok(!link.headers.some(h => h.name === "cookie"));

  const head = await fetch(url, "HEAD");
  assert.equal(head.status, 200);
  assert.equal(await head.text(), "");
  assert.equal(requests.at(-1).body.method, "HEAD");

  snapshot.node.status = "disabled";
  assert.equal((await fetch(url)).status, 404);
  assert.equal(requests.length, 5);
  snapshot.node.status = "active";
  redirect = true;
  const failure = await fetch(url);
  assert.equal(failure.status, 503);
  assert.equal(await failure.text(), "");
  assert.equal(requests.length, 7);

  redirect = false;
  snapshot.node.edge.hosts = ["other.example.org"];
  assert.equal((await fetch(url)).status, 404);
  assert.equal(requests.length, 8);
  snapshot.node.edge.hosts = [host];
  reply.body = "a".repeat(8 << 20);
  const large = await fetch(url);
  assert.equal(large.status, 200);
  assert.equal((await large.arrayBuffer()).byteLength, 8 << 20);
  reply.body += "a";
  assert.equal((await fetch(url)).status, 503);

  await worker.scheduled({ cron: "* * * * *" });
  const report = requests.at(-1).body;
  assert.deepEqual(report.roles, ["edge", "relay"]);
  assert.equal(report.node_id, snapshot.node.id);
  assert.equal(report.inbound.listening, true);

  limited = true;
  const count = requests.length;
  const throttled = await fetch(url);
  assert.equal(throttled.status, 503);
  assert.ok(Number(throttled.headers.get("retry-after")) > 100);
  assert.equal((await fetch(url)).status, 503);
  assert.equal(requests.length, count + 1);
});

test("Relay in workerd", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "abyss-cloudflare-"));
  t.after(() => rmSync(directory, { recursive: true }));
  const [key, cert] = ["key.pem", "cert.pem"].map(name => join(directory, name));
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", key, "-out", cert,
    "-subj", "/CN=relay.example.com", "-addext", "subjectAltName=DNS:relay.example.com",
  ], { stdio: "ignore" });

  const snapshot = fixture("config.relay-websocket");
  const relay = snapshot.node.relay;
  relay.devices.length = 2;
  // The private keys of the devices in device.rs.
  [0x01, 0x32].forEach((byte, i) => {
    const der = Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), Buffer.alloc(32, byte)]);
    const pair = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" }));
    relay.devices[i].key = pair.export({ format: "jwk" }).x;
  });
  const reports = [];
  let configs = 0;
  let failure = 0;
  async function panel(req) {
    assert.equal(req.headers.get("authorization"), "Bearer test-machine");
    if (failure) return new Response(null, { status: failure });
    if (req.method === "POST") {
      reports.push(await req.json());
      return new Response(null, { status: 204 });
    }
    configs += 1;
    return Response.json(snapshot);
  }

  const settings = options(panel, {
    host: "127.0.0.1",
    https: true,
    httpsKey: readFileSync(key, "utf8"),
    httpsCert: readFileSync(cert, "utf8"),
  });
  const mf = new Miniflare(settings);
  t.after(() => mf.dispose());
  const tick = async () => (await mf.getWorker()).scheduled({ cron: "* * * * *" });
  await tick();
  const first = reports.at(-1);
  assert.equal(first.node_id, snapshot.node.id);
  assert.equal(first.inbound.listening, true);
  assert.equal(first.seq, 1);

  // Nothing but a WebSocket at a credential reaches the object.
  for (const [path, headers] of [["", {}], [relay.uuid, {}], ["other", { upgrade: "websocket" }]]) {
    assert.equal((await mf.dispatchFetch(`https://relay.example.com/${path}`, { headers })).status, 404);
  }
  assert.equal(reports.length, 1);
  assert.equal(configs, 1);

  const devices = async () => {
    const args = ["test", "--locked", "-p", "abyss-cloudflare", "--test", "device", "--", "--ignored"];
    const env = {
      ...process.env,
      WORKER_PORT: (await mf.ready).port,
      WORKER_ROOT: new X509Certificate(readFileSync(cert)).raw.toString("base64"),
      WORKER_CREDENTIAL: relay.uuid,
      WORKER_TOKEN: relay.token,
      WORKER_KEY: first.inbound.link_key,
    };
    await promisify(execFile)("cargo", args, { env });
  };
  await devices();
  await tick();
  const second = reports.at(-1);
  assert.equal(second.boot_id, first.boot_id);
  assert.equal(second.seq, 2);
  assert.equal(second.inbound.link_key, first.inbound.link_key);
  assert.equal(second.traffic.up, 2000 * 1200 + 6);
  assert.equal(second.traffic.down, second.traffic.up);

  // A new object has the same key and devices, even without the panel.
  failure = 502;
  await mf.setOptions(settings);
  await devices();
  await tick();
  assert.equal(reports.length, 2);
  failure = 0;
  await tick();
  // The report that was refused comes first, as it was.
  const [third, fourth] = reports.slice(2);
  assert.equal(third.inbound.link_key, first.inbound.link_key);
  assert.equal(third.traffic.up, second.traffic.up);
  assert.deepEqual([third.seq, fourth.seq], [1, 2]);
  assert.equal(fourth.traffic.up, 0);
  assert.notEqual(third.boot_id, first.boot_id);

  // A deleted machine serves nobody, not even after a restart.
  const connect = async () => {
    const response = await mf.dispatchFetch(`https://relay.example.com/${relay.uuid}`, {
      headers: { upgrade: "websocket" },
    });
    response.webSocket?.accept();
    response.webSocket?.close();
    return response.status;
  };
  assert.equal(await connect(), 101);
  failure = 410;
  await tick();
  assert.equal(await connect(), 404);
  failure = 502;
  await mf.setOptions(settings);
  assert.equal(await connect(), 404);
});
