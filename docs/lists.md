# Exit node lists

An Exit node keeps a validated list under `lists/<digest>.txt` in its private state directory. The filename uses the first 16 bytes of the SHA-256 digest of the configured URL, in lowercase hex. The first line is a JSON object with optional `etag` and `last_modified` strings. The original body follows the newline. The file modification time records the last successful check.

The worker checks a valid copy daily. Requests use HTTPS, skip environment proxies and pin the resolved addresses. Each redirect gets another destination check. Only the original origin receives cache validators. An HTTP 304 renews a validated copy. Empty, oversized or suspiciously small replacements leave the previous list in force. Failed checks wait 1 minute, 5 minutes, 30 minutes, 2 hours and then 6 hours between attempts. Only one list downloads at a time. Changing a device permission does not wait for remote I/O.

## Offline HTTPS integration test

Use a disposable Linux host with permission to create network and mount namespaces. Run the following in the workspace root. The address in the fixture must pass the same destination check as a real external server. A namespace-local route directs it to the local TLS server. The namespace has no default route. The temporary hosts file and CA only affect the test.

```sh
cargo test --locked -p abyssd --test lists --no-run
unshare -mn --propagation private sh -eu <<'LAB'
test "$(readlink /proc/1/ns/net)" != "$(readlink /proc/self/ns/net)"
test "$(readlink /proc/1/ns/mnt)" != "$(readlink /proc/self/ns/mnt)"
ip link set lo up
test -z "$(ip route show default)"
ip route add local 11.0.0.8/32 dev lo
hosts=$(mktemp)
printf '127.0.0.1 localhost\n11.0.0.8 lists.example.org\n' > "$hosts"
mount --bind "$hosts" /etc/hosts
rm "$hosts"
cargo test --offline --locked -p abyssd --test lists -- --ignored
LAB
```

The test performs a fresh download, a conditional request returning 304, an attempted replacement with a much smaller file and a redirect to loopback. It checks the reported problem and the persisted copy after each run.
