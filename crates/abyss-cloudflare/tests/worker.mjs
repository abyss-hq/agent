// Exercise the compiled WebAssembly with a local-only Node API.
import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import test from "node:test";
import { Miniflare, Response } from "miniflare";

function fixture(name) {
  return JSON.parse(readFileSync(new URL(`../../../protocol/v1/testdata/${name}.json`, import.meta.url)));
}

test("Edge in workerd", async (t) => {
  const snapshot = fixture("config.edge");
  const reply = fixture("link-answer.app");
  const origin = "https://panel.example.org";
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

  const modules = {};
  for (const file of globSync("build/**/*.{js,wasm}")) {
    if (file.endsWith(".wasm")) {
      modules[file] = { type: "wasm", contents: readFileSync(file) };
    } else {
      modules[file] = { type: "esm", contents: readFileSync(file, "utf8") };
    }
  }
  const mf = new Miniflare({
    cf: false,
    upstream: `https://${host}`,
    workers: [{
      config: {
        name: "abyss-cloudflare",
        compatibilityDate: "2026-12-01",
        manifest: { mainModule: "build/index.js", modulesRoot: process.cwd(), modules },
        env: {
          ABYSS_PANEL: { type: "text", value: origin },
          ABYSS_BEARER: { type: "text", value: "test-machine" },
        },
      },
      dev: { outboundService: { type: "fetcher", handler: panel } },
    }],
  });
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
  assert.deepEqual(report.roles, ["edge"]);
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
