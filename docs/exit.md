# Internet exit and kill switch

A Mesh computer can send all of its internet traffic through an ordinary Exit node. The connection uses VLESS over TCP with REALITY and Vision or in a WebSocket with TLS, as any other device of the Exit node. Mesh keeps working next to it. Selecting an exit also turns on a kill switch: whatever does not go through the exit is blocked.

## Use it

The agent needs the links of its own device, as shown by the panel: `vless://` lines or a whole subscription. They contain a credential, so the command reads them from standard input. Other protocols in a subscription are skipped.

```sh
curl -fsS "$SUBSCRIPTION" | sudo abyss exit import
sudo abyss exit list
sudo abyss exit use Germany
sudo abyss exit auto
sudo abyss exit off
```

`use` takes a name or a number from the list and stays with that exit. Without one it lets you choose. `auto` keeps the current exit while it works. After two failed checks in a row it moves to the first other exit that answers. A failure takes 10 to 15 seconds to notice. An application has to open its connections again after a change of the exit. The choice survives a restart. `abyss status` shows it in one line, `abyss exit list --json` is meant for scripts.

On a remote computer arrange console access first. SSH from the internet or from the local network stops as soon as an exit is selected. SSH over Mesh continues.

## What is blocked

Only these packets leave the computer outside of the tunnel to the exit:

- those of the agent itself, for the panel, Mesh and the exit
- the Mesh network
- DHCP and IPv6 neighbor discovery, without which the network card has no connection

The local network, including printers and the router, is not reachable. Neither are sockets bound to a network card, and connections from before the switch are cut off. ICMP does not pass an exit, so `ping` to the internet fails. QUIC on UDP port 443 is dropped and browsers use TCP instead. IPv6 works if the exit has it. Otherwise names resolve to IPv4 only.

DNS queries of all applications go through the exit to 1.1.1.1, or to 9.9.9.9 if the first one is slow. The resolver of the local network sees only the names of the panel, of the exits, of the relays with a WebSocket and of the entrances to the others.

The block does not depend on the running agent. It stays when the exit fails, when the agent stops or crashes, when the panel removes this computer and after a reboot. On Linux the unit `abyssd-guard.service` restores it before the network starts. The agent repairs rules that another program has removed, a flushed firewall at once and policy routes within 10 seconds. A damaged choice on disk counts as protected.

If the agent cannot start, release the block from the local console. The command refuses while an agent controls the exit. Uninstalling the agent does the same.

```sh
sudo abyss exit recover
```

## Requirements

- Linux needs a kernel with nftables, the `ip` utility and the service user from the installer. Refresh the units by running the installer again after an update from a version without exits.
- Strict reverse path filtering (`net.ipv4.conf.*.rp_filter` = 1) would drop replies to the agent. The agent then refuses to start and names the setting. Use 2.
- macOS uses PF with the default `com.apple/*` anchor. An existing PF configuration with earlier quick rules is refused. The agent turns PF on if necessary and leaves it on until the next restart, also after `exit off`. Without the agent's rules this changes nothing.
- The kill switch covers programs of this computer. Forwarded traffic, such as that of containers and virtual machines with their own network, neither uses the exit nor is blocked.

## Verify

The scenario below needs root on Linux with `nft`, `ip`, `python3` and `setpriv`. It creates its own network and mount namespaces with two Exit nodes and counts every packet that reaches the router outside of an exit.

```sh
cargo test --locked -p abyssd --test exit --no-run
sudo unshare -n -m --propagation private \
  target/debug/deps/exit-<hash> --ignored --exact end_to_end --nocapture
```

The macOS rules are installed with the [`pfctl`](https://github.com/mullvad/pfctl-rs) crate. They have no automated test here yet.
