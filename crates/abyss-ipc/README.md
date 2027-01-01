# abyss-ipc

The CLI and desktop client use the same local HTTP/1 API over a Unix socket,
or over a named pipe on Windows.
The daemon remains a separate process and owns enrollment, tunnels, DNS and
the kill switch. A client can keep its `Client` across daemon restarts.

## Read the running agent

A desktop application normally uses the separate socket of the system device agent.

```rust
use abyss_ipc::{Client, DESKTOP_SOCKET, Status};

async fn connected() -> Result<Option<bool>, abyss_ipc::Error> {
    let agent = Client::at(DESKTOP_SOCKET)?;
    let Status::Device(device) = agent.status().await? else {
        return Ok(None);
    };
    Ok(device.internet.map(|exit| exit.running))
}
```

An older device may have no `internet` field. Even when `running` is false,
`kill_switch` may still be true. A failed request leaves the state unknown.
After `exit_use`, `exit_auto` or `exit_off`, read back the status. A successful
command means the agent accepted it. The tunnel can still be starting.

Use `Client::connect().await?` to check the private socket of an installed
agent, or `Client::at(path)?` for any explicit socket, including a test agent.
The client disables proxies, redirects and request retries. Each request uses
one stream. Requests are limited to 1 MiB and responses to 16 MiB on the client.

## Routes

| Method and path | Private socket | Desktop socket |
| --- | --- | --- |
| `GET /v1/healthz` | Health check | View |
| `GET /v1/status` | Full status document | View, device fields only |
| `GET /v1/users` | Server counters | Unavailable |
| `POST /v1/exit/use` | Exit name or list number | Control |
| `POST /v1/exit/auto` | Automatic choice | Control |
| `POST /v1/exit/off` | Release the block | Control |
| `POST /v1/exit/import` | Subscription on stdin via the CLI | Unavailable |

The desktop socket requires a fresh authorization for each request.
See the access policies of [Linux](../../docs/install.md#linux-desktop), [macOS](../../docs/install.md#macos-desktop)
and [Windows](../../docs/install.md#windows).
There is no route for registration, arbitrary file access or recovery.

## Features

- The default build includes the typed client and shared data types. It does
  not depend on a tunnel implementation.
- `server` provides the axum routers, bounded listeners and `Handler`
  trait. The daemon supplies runtime snapshots, operations and authorization.
  Desktop access is denied unless the handler grants it.
- `typescript` enables `ts-rs` for the desktop binding test. The production
  binaries do not require the generator.

Run `cargo test --locked -p abyss-ipc --all-features` at the workspace root.
