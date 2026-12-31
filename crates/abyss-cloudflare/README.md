# Abyss Edge on Cloudflare Workers

`abyss-cloudflare` serves HTTPS subscription links on Cloudflare custom domains.
It runs as a separate Edge machine with a [Node API v1](../../protocol/v1/README.md)
bearer. Cloudflare handles TLS. The Worker needs no storage or Durable Object.

For each valid `GET` or `HEAD` under `/s/`, the Worker reads `GET /config` from the
panel. Only a dedicated Edge assignment in state `active` or `draining` may serve a
host in `edge.hosts`. For an allowed host it sends an authenticated `POST /links`
to the panel. The path travels in the JSON body without the query string.
The Worker uses `CF-Connecting-IP` for the client address, drops credentials
and proxy headers, and marks the response `private, no-store`.

A valid link takes two panel requests. Changes to the assignment take effect
on the next request. The Worker keeps no copy of the snapshot or subscription.
Panel errors and redirects fail closed with HTTP 503. On a panel HTTP 429,
the current Worker isolate honors `Retry-After` for up to five minutes.
Each subrequest has a 10-second deadline. The limits are 1 MiB for an Edge
snapshot, 17 MiB for the link answer JSON and 8 MiB for the UTF-8 subscription.

## Local checks

Use the [workspace toolchain](../../docs/development.md#build), Node.js 24 or
later and npm. On Linux, building worker-build also needs OpenSSL development
headers. Run the following from the repository root.

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked worker-build --version 0.10.0
cargo test --locked -p abyss-cloudflare
cargo clippy --locked -p abyss-cloudflare --target wasm32-unknown-unknown -- -D warnings
cd crates/abyss-cloudflare
npm install --prefix . --no-save --no-package-lock wrangler@4 miniflare@5
npx wrangler deploy --dry-run
node --test tests/worker.mjs
```

The dry run builds the Worker. Miniflare runs that WebAssembly in workerd
with an in-process test panel and the public v1 fixtures. The test needs no
Cloudflare account, live subscription or real machine credential.

## Deploy

1. In [wrangler.toml](wrangler.toml), set `ABYSS_PANEL` to the panel's HTTPS
   origin with a lowercase DNS name, for example `https://panel.example.org`.
   The Worker adds `/api/node/v1`. Set one custom domain in `routes` for each
   subscription hostname in your Cloudflare zone. Keep the panel on a separate
   hostname. Keep request logging and tracing off for subscription URLs.
2. Register a **new machine** with the native agent on your computer. Use a
   private directory outside the repository. Run these commands from the
   repository root after installing the tools above and `jq`.

   ```sh
   cargo build --locked -p abyssd
   state="$(mktemp -d "$HOME/abyss-cloudflare.XXXXXXXX")"
   target/debug/abyssd --state-dir "$state" join --hostname abyss-cloudflare --url https://panel.example.org
   ```

3. Approve the machine in the panel. Keep its credentials private and use them
   only for this Worker. From the same shell, upload the bearer as a Worker
   secret with the first deployment.

   ```sh
   cd crates/abyss-cloudflare
   npx wrangler login
   jq -e '{ABYSS_BEARER: .bearer}' "$state/credentials.json" > "$state/secrets.json"
   npx wrangler deploy --secrets-file "$state/secrets.json"
   rm "$state/secrets.json"
   ```

4. Once the first scheduled report advertises `edge`, assign the machine the
   Edge role and the same hostnames in the panel. Use a subscription client to
   verify a link. Adding a domain requires both the Cloudflare route and the
   panel assignment. Run `npx wrangler deploy` to publish route or code changes.

The cron trigger sends an independent, zero-traffic `POST /report` every
minute. The schedule in `wrangler.toml` sets the interval. The report reflects the
assignment and cannot verify Cloudflare DNS or certificate expiry. If the
machine is removed, delete its Worker secret or the deployment too.

This build serves Edge only. Existing [Mesh relay lanes](../../docs/wire.md#what-travels)
use VLESS + REALITY and the relay also receives UDP probes. A WebSocket
relay on Durable Objects would need a new device transport.
