#!/bin/bash
# Names of the Mesh in a system with systemd-resolved, as the installed service
# sets them. It needs Docker and root, and changes nothing of the host.
#
#   cargo test --locked -p abyssd --test computer --no-run
#   crates/abyssd/tests/resolved/names.sh target/debug/deps/computer-<hash> target/debug/abyssd
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
test=$1 agent=$2 name=abyss-resolved-$$
docker build -q -t abyss-resolved "$here" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
docker run -d --name "$name" --privileged --cgroupns=private --network none --tmpfs /run --tmpfs /tmp \
  abyss-resolved >/dev/null
docker cp -qL "$test" "$name:/opt/computer"
docker cp -qL "$agent" "$name:/opt/abyssd"
docker exec -i "$name" bash -euo pipefail <<'EOF'
chmod 755 /opt/computer /opt/abyssd
for _ in {1..50}; do systemctl is-active -q systemd-resolved && break; sleep 0.2; done
echo 'nameserver 127.0.0.53' >/etc/resolv.conf
# The test plays the server of the network, without the rights of root.
sysctl -qw net.ipv4.ip_unprivileged_port_start=53
for i in 0 1 2; do ip link add "other$i" type dummy; done
ip addr add 192.0.2.1/24 dev other0
ip link set other0 up
resolvectl dns other0 192.0.2.1
resolvectl default-route other0 yes

service() {
	ABYSS_TEST_RESOLVED=1 timeout 60 setpriv --reuid abyssd --regid abyssd --clear-groups \
		--inh-caps -all,+net_admin --ambient-caps +net_admin --bounding-set -all,+net_admin \
		/opt/computer --ignored --exact names_reach_other_programs --nocapture 2>&1
}
echo '== without the permission of polkit the agent says what to do'
refused=$(service || true)
grep -m 1 -F 'Run the installer again' <<<"$refused"
echo '== with it'
/opt/abyssd permit-names
sleep 1
service
echo '== in another network it leaves the interfaces of this one alone'
for i in 0 1 2; do resolvectl domain "other$i" "other$i.example"; done
before=$(resolvectl domain)
unshare -n sh -c 'ip link set lo up
  exec timeout 60 /opt/computer --ignored --exact kernel_tun_through_reality_and_relay --nocapture'
[ "$before" = "$(resolvectl domain)" ]
echo 'names.sh: passed'
EOF
