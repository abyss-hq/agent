# Abyss domains and Lighthouse on Cloudflare Workers

`abyss-cloudflare` serves two functions of the agent without a server. With the
function **Domains** (role `edge`) it answers HTTPS subscription links on
Cloudflare custom domains. As a **Lighthouse** (role `relay`) it passes on what
the computers of a private network say to each other. The Worker is a
machine of its own with a [Node API v1](../../protocol/v1/README.md) bearer, and
can have either role or both. Cloudflare handles TLS.

## Domains

For each valid `GET` or `HEAD` under `/s/`, the Worker reads `GET /config` from the
panel. Only an assignment of the role `edge` in state `active` or `draining` may serve a
host in `edge.hosts`. For an allowed host it sends an authenticated `POST /links`
to the panel. The path travels in the JSON body without the query string.
The Worker uses `CF-Connecting-IP` for the client address, drops credentials
and proxy headers, and marks the response `private, no-store`.

A valid link takes two panel requests. Changes to the assignment take effect
on the next request. The Worker keeps no copy of the snapshot or subscription.
Panel errors and redirects fail closed with HTTP 503. On a panel HTTP 429,
the current Worker isolate honors `Retry-After` for up to five minutes.
Each subrequest has a 10-second deadline. The limits are 1 MiB for the
snapshot, 17 MiB for the link answer JSON and 8 MiB for the UTF-8 subscription.

## Lighthouse

The Worker is a Lighthouse over WebSocket. A Transit node needs a server
running the native agent.

Devices open a WebSocket at `wss://<host>/<uuid>`, as [wire.md](../../docs/wire.md#frames)
describes. Everything else at this path is a 404. The relay needs the transport
`ws` in the panel. With REALITY it reports that it does not listen.

All devices have to meet in one place, so one Durable Object serves the whole
network. It keeps in its storage the key that devices know the relay by, and the
last snapshot. With them the network goes on while the panel is unreachable. The
object asks the panel every minute, and before it lets a device in when the last
answer is older than 5 seconds. A removed device loses its connection within a
minute. When the panel says that the machine was deleted, the relay stops.

- **No UDP.** The relay cannot tell devices how the internet sees them, so fewer
  of them find a [direct path](../../docs/mesh.md#direct-paths). A relay with an
  address of its own is the better first choice.
- **Place.** An object stays near where it was first created. Set `ABYSS_LOCATION`
  in `wrangler.toml` before the first deployment to one of the
  [location hints](https://developers.cloudflare.com/durable-objects/reference/data-location/),
  for example `weur`.
- **Cost.** Connected devices keep the object awake, about 330,000 GB-seconds in a
  month. Every device adds some 35,000 small messages a day. Compare that with
  the [limits and prices](https://developers.cloudflare.com/durable-objects/platform/pricing/)
  of your plan.
- **Terms.** Read what the [terms of Cloudflare](https://www.cloudflare.com/terms/)
  say about VPN and proxy services before you rely on it. They can end the service.
- **What Cloudflare sees.** Which key talks to which, when and how much. The
  packets stay encrypted between the devices.

A deployment restarts the object. Devices connect again by themselves.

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
with an in-process test panel and the public v1 fixtures. For the relay it starts
`tests/device.rs`, in which two devices meet over the client of the agent. The
`openssl` command makes the certificate for it. The test needs no
Cloudflare account, live subscription or real machine credential.

## Deploy

1. In [wrangler.toml](wrangler.toml), set `ABYSS_PANEL` to the panel's HTTPS
   origin with a lowercase DNS name, for example `https://panel.example.org`.
   The Worker adds `/api/node/v1`. Set one custom domain in `routes` for each
   hostname of the subscriptions and of the relay in your Cloudflare zone. Keep the panel on a separate
   hostname. Keep request logging and tracing off, the paths are credentials.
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

4. Once the first scheduled report advertises `edge` and `relay`, assign a role
   in the panel. The role `edge` gets the same hostnames as the routes, a Lighthouse the
   transport `ws` at one of them. Verify a link with a subscription client
   and the relay with `abyss status` on a computer. Adding a domain requires both
   the Cloudflare route and the panel assignment. Run `npx wrangler deploy` to
   publish route or code changes.

The cron trigger sends `POST /report` every minute, the schedule in
`wrangler.toml` sets the interval. It has the traffic and the devices of the relay
since the last one. A report that did not arrive is repeated. It
cannot verify Cloudflare DNS or certificate expiry. If the machine is removed,
delete its Worker secret or the deployment too.
