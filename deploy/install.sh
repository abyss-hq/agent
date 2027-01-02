#!/bin/sh
# Installs the Abyss agent on Linux with systemd, or updates it:
#
#   curl -fsSL <panel>/install.sh | sudo sh
#   curl -fsSL <panel>/install.sh | sudo sh -s -- <join key>            for scripts
#   curl -fsSL <panel>/install.sh | sudo sh -s -- --device              to require a personal device
#   curl -fsSL <panel>/install.sh | sudo sh -s -- --enable-updates      managed Linux hosts only
#   curl -fsSL <panel>/install.sh | sudo sh -s -- --uninstall [--purge]
#
# A Mac joins as a personal device. On Linux the owner is chosen in the panel.
#
# A panel hands out this file with its address in `url`; a copy from the repository
# needs --url <panel>. The agent is that of the latest public release, and of the
# panel when it serves a build of its own and puts its address into `from`. To
# install from another trusted directory use --from <https-url-or-absolute-path>.
#
# Without a key it shows a link and a code, and waits until somebody approves
# the device in the panel. An update preserves the existing owner.
#
# All of the work is in functions, and the last line calls them: a download that
# was cut short runs nothing.
set -eu

url='__ABYSS_URL__'
from='https://github.com/abyss-hq/agent/releases/latest/download'
bin_dir=/usr/local/bin
unit_dir=/etc/systemd/system
state_dir=/var/lib/abyssd
systemd_dir=/run/systemd/system
# The first by name: any other file that sets the same comes later and wins.
sysctl_file=/etc/sysctl.d/00-abyssd.conf
sysctl_dirs='/etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d'
sysctl_conf=/etc/sysctl.conf
tw_reuse=/proc/sys/net/ipv4/tcp_tw_reuse
# The service writes its permission to set the names of the Mesh there.
polkit_dir=/etc/polkit-1
service=abyssd
updates=abyssd-updates
update_sha256='665717dfee0582c2f3f3346b38cb8635a2b96c536bb121a9e721ad1a0c50bfb4'
update_binding=/etc/abyssd-updates.json
update_lock=/run/abyssd-install.lock
python=/usr/bin/python3
# It blocks the internet at boot if this computer has selected an exit.
guard_file=abyssd-guard.service
log_hint="journalctl -u $service"
mac=no
# The same on a Mac, where launchd runs the service.
mac_state_dir=/var/db/abyssd
mac_unit_dir=/Library/LaunchDaemons
mac_label=io.abyssd.daemon
mac_log=/var/log/abyssd.log
tmp=''
# A plain `su` keeps the PATH of a user, which may lack useradd.
PATH=$PATH:/usr/sbin:/sbin

die() {
	printf 'install.sh: %s\n' "$1" >&2
	exit 1
}

has() { command -v "$1" >/dev/null 2>&1; }

cleanup() {
	[ -z "$tmp" ] || rm -f "$tmp"
	rm -f "$unit_dir/.$unit_file.new" "$unit_dir/.$guard_file.new" "$unit_dir/.$updates.service.new" "$unit_dir/.$updates.timer.new"
}

# fetch writes the document at $1 to the file $2, or to stdout for "-".
fetch() {
	case $1 in
	/*) if [ "$2" = - ]; then cat "$1"; else cat "$1" >"$2"; fi; return ;;
	esac
	if has curl; then
		case $1 in
		https://*) curl --proto '=https' -fsSL --connect-timeout 15 --retry 3 -o "$2" "$1" ;;
		*) curl -fsSL --connect-timeout 15 --retry 3 -o "$2" "$1" ;;
		esac
	else
		wget -q -T 30 -t 3 -O "$2" "$1"
	fi
}

# sha256 of stdin.
sha256() { if has sha256sum; then sha256sum; else shasum -a 256; fi; }

# identity changes with every join.
identity() { sha256 2>/dev/null <"$state_dir/credentials.json" || true; }

# Personal credentials have a device_id. Network credentials have a machine_id.
is_device() { [ -n "$(sed -n '/"device_id"/p' "$state_dir/credentials.json" 2>/dev/null)" ]; }

# stop_mac ends the service. launchd says when it has gone, not that it goes.
stop_mac() {
	launchctl bootout "system/$mac_label" >/dev/null 2>&1 || true
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
		launchctl print "system/$mac_label" >/dev/null 2>&1 || return 0
		sleep 1
	done
	die "cannot stop the service $service"
}

start_mac() {
	stop_mac
	launchctl enable "system/$mac_label" || die "cannot enable the service $service"
	launchctl bootstrap system "$unit_dir/$unit_file" || die "the service did not start: see $log_hint"
	sleep 1
	case $(launchctl print "system/$mac_label" 2>/dev/null) in
	*'state = running'*) ;;
	*) die "the service stopped again: see $log_hint" ;;
	esac
}

start_linux() {
	systemctl daemon-reload
	systemctl enable "$service" >/dev/null 2>&1 || die "cannot enable the service $service"
	systemctl restart "$service" || die "the service did not start: see $log_hint"
	sleep 1
	systemctl is-active --quiet "$service" || die "the service stopped again: see $log_hint"
}

# The agent service can change neither its binary nor its unit.
# Confirm eligibility with the host's own panel before registering a timer.
enable_updates() {
	case $url in
	https://*) url=${url%/} ;;
	*) die "managed updates require the HTTPS address of the panel" ;;
	esac
	has flock || die "managed updates need flock"
	[ -x "$python" ] && [ -x "$bin_dir/abyssd" ] && [ -f "$unit_dir/$unit_file" ] ||
		die "managed updates need Python 3 and the installed Linux agent"
	tmp=$(mktemp "$bin_dir/.abyssd-updates.XXXXXX")
	fetch "$url/agent/managed-updates.py" "$tmp" || die "cannot fetch the managed updater"
	got=$(sha256 <"$tmp")
	[ "${got%% *}" = "$update_sha256" ] || die "wrong checksum of the managed updater"
	"$python" -I "$tmp" --enable "$url" || die "the panel must confirm this managed machine"
	chmod 0600 "$tmp"
	mv -f "$tmp" "$bin_dir/$updates.py"
	tmp=''
	cat >"$unit_dir/.$updates.service.new" <<EOF
[Unit]
Description=Apply the selected Abyss agent release
After=network-online.target
ConditionPathExists=$update_binding

[Service]
Type=oneshot
ExecStart=$python -I $bin_dir/$updates.py
TimeoutStartSec=8min
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
ProtectSystem=full
ReadWritePaths=$bin_dir $unit_dir
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
EOF
	cat >"$unit_dir/.$updates.timer.new" <<EOF
[Unit]
Description=Check for requested Abyss agent updates

[Timer]
OnActiveSec=5s
OnUnitInactiveSec=1min
AccuracySec=5s
RandomizedDelaySec=5s

[Install]
WantedBy=timers.target
EOF
	mv -f "$unit_dir/.$updates.service.new" "$unit_dir/$updates.service"
	mv -f "$unit_dir/.$updates.timer.new" "$unit_dir/$updates.timer"
	systemctl daemon-reload
	systemctl enable --now "$updates.timer"
	echo "Managed updates enabled. Only versions selected in the panel will be installed."
}

disable_updates() {
	[ "$mac" = no ] && [ -e "$unit_dir/$updates.timer" ] || return 0
	systemctl disable --now "$updates.timer" || die "cannot disable managed updates"
	rm -f "$unit_dir/$updates.service" "$unit_dir/$updates.timer" "$bin_dir/$updates.py" "$update_binding"
	systemctl daemon-reload
}

uninstall() {
	disable_updates
	if [ -e "$unit_dir/$unit_file" ]; then
		if [ "$mac" = yes ]; then
			stop_mac
		else
			systemctl disable --now "$service" >/dev/null 2>&1 || die "cannot stop the service $service"
		fi
		rm -f "$unit_dir/$unit_file"
		[ "$mac" = yes ] || systemctl daemon-reload
	fi
	# The block of a selected exit outlives the service. Do not remove the only
	# program that can lift it.
	if [ -e "$state_dir/exit.json" ]; then
		"$bin_dir/abyssd" exit recover || die "cannot release the kill switch: see sudo abyss exit recover"
	fi
	if [ -e "$unit_dir/$guard_file" ]; then
		rm -f "$unit_dir/$guard_file"
		systemctl daemon-reload
	fi
	rm -f "$bin_dir/abyss" "$bin_dir/abyssd"
	if [ "$mac" = yes ]; then
		rm -f "$mac_log"
	else
		forget_ports
		rm -f "$polkit_dir/rules.d/50-abyssd.rules" "$polkit_dir/localauthority/50-local.d/50-abyssd.pkla"
	fi
	if [ "$purge" = yes ]; then
		rm -rf "$state_dir"
		echo "The agent and its state are removed."
	else
		echo "The agent is removed; its identity stays in $state_dir (--purge removes that too)."
	fi
	echo "The panel still lists this machine until you delete it there."
}

# A flood of connections to a REALITY server makes it open as many to its site, and
# the local port of each stays taken for a minute after its end, until none is left
# and the server stands still. With 1 a port serves again after a second. No right of
# the service allows this, so it is done here. It is an improvement and no condition:
# a container or a kernel that refuses it gets the agent all the same.
reuse_ports() {
	if set_by_others; then
		rm -f "$sysctl_file"
		return 0
	fi
	{
		mkdir -p "${sysctl_file%/*}" && printf '%s\n' \
			'# From the installer of the Abyss agent, which writes it again with every update.' \
			'# To have another value, set it in a file of your own: the installer leaves it alone.' \
			'net.ipv4.tcp_tw_reuse = 1' >"$sysctl_file"
	} 2>/dev/null || true
	change_tw_reuse 2 1
}

forget_ports() {
	[ -e "$sysctl_file" ] || return 0
	rm -f "$sysctl_file"
	set_by_others || change_tw_reuse 1 2
}

# set_by_others: the administrator or the system has a value of its own.
set_by_others() {
	# Each directory supplies its own glob.
	# shellcheck disable=SC2086
	for file in "$sysctl_conf" $(printf "%s/*.conf " $sysctl_dirs); do
		[ "$file" != "$sysctl_file" ] && [ -r "$file" ] || continue
		[ -z "$(sed -n '/^[[:space:]]*-\{0,1\}net[./]ipv4[./]tcp_tw_reuse[[:space:]]*=/p' "$file")" ] || return 0
	done
	return 1
}

# change_tw_reuse sets the running value $1 to $2. Any other was set by hand and stays;
# 2 is what a kernel begins with. Before Linux 4.19 that is 0, and there the file
# counts from the next boot. sed and not read, which in dash misses the newline of a
# file in /proc/sys.
change_tw_reuse() {
	{ [ "$(sed -n 1p "$tw_reuse")" = "$1" ] && echo "$2" >"$tw_reuse"; } 2>/dev/null || true
}

# as_service runs a program as the user of the service.
as_service() { if [ "$mac" = yes ]; then "$@"; else runuser -u "$service" -- "$@"; fi; }

install_agent() {
	case $url in
	http://* | https://*) url=${url%/} ;;
	*) [ -n "$key" ] || die "this copy has no panel address: download it from <panel>/install.sh, or add --url <panel>" ;;
	esac
	from=${from%/}
	case $from in
	/*) ;;
	https://* | http://127.0.0.1:* | http://127.0.0.1/* | http://localhost:* | http://localhost/* | http://\[::1\]:* | http://\[::1\]/*)
		has curl || has wget || die "curl or wget is needed"
		;;
	*) die "use HTTPS, a loopback HTTP server, or a local absolute path with --from" ;;
	esac
	name=abyssd-linux
	needs='mktemp sha256sum install useradd runuser'
	if [ "$mac" = yes ]; then
		name=abyssd-darwin
		needs='mktemp shasum install launchctl'
	fi
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "no agent for the processor $(uname -m): it runs on amd64 and arm64" ;;
	esac
	# A terminal that runs under Rosetta calls an Apple processor x86_64.
	if [ "$mac" = yes ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then arch=arm64; fi
	name=$name-$arch
	for tool in $needs; do
		has "$tool" || die "$tool is needed"
	done

	# Next to its final place: /tmp may be mounted noexec, and the last step is
	# a rename. It is not executable before its checksum is right.
	mkdir -p "$bin_dir"
	tmp=$(mktemp "$bin_dir/.abyssd.XXXXXX")
	sums=$(fetch "$from/SHA256SUMS" -) || die "cannot download $from/SHA256SUMS"
	want=$(printf '%s\n' "$sums" | sed -n "s/^\([0-9a-f]\{64\}\) [ *]$name\$/\1/p")
	[ -n "$want" ] || die "$from/SHA256SUMS does not name $name"
	fetch "$from/$name" "$tmp" || die "cannot download $from/$name"
	got=$(sha256 <"$tmp")
	[ "${got%% *}" = "$want" ] || die "the checksum of $name is wrong: nothing was installed, try again"
	chmod 0755 "$tmp"
	# Check the binary before enrollment. An initial interactive join can
	# still choose a personal device, which needs the guard and desktop IPC.
	unit=$("$tmp" unit $device) || die "the agent does not run on this machine"

	if [ "$mac" = yes ]; then
		# Only root makes a network interface there.
		install -d -m 0700 -o root -g wheel "$state_dir"
	else
		id "$service" >/dev/null 2>&1 ||
			useradd --system --user-group --no-create-home --home-dir "$state_dir" --shell /bin/false "$service"
		install -d -m 0700 -o "$service" -g "$service" "$state_dir"
	fi
	# Joined before anything is replaced: a refusal leaves an installed agent as
	# it was. printf is part of the shell, so the key is in no argument list.
	before=$(identity)
	if [ -n "$key" ]; then
		printf '%s\n' "$key" | as_service "$tmp" join --if-changed - >/dev/null
	else
		# stdin is this script.
		as_service "$tmp" join --if-changed $device --url "$url" </dev/null
	fi || die "the machine did not join: nothing was installed"

	if is_device && [ -z "$device" ]; then
		unit=$("$tmp" unit --device) || die "cannot prepare the personal device service"
	fi
	mv -f "$tmp" "$bin_dir/abyssd"
	tmp=''
	# The service is abyssd, and people call it as abyss.
	ln -sf abyssd "$bin_dir/abyss"
	case $unit in
	*Wants=$guard_file*)
		"$bin_dir/abyssd" unit --guard >"$unit_dir/.$guard_file.new" || die "cannot prepare the early kill switch"
		mv -f "$unit_dir/.$guard_file.new" "$unit_dir/$guard_file"
		;;
	esac
	printf '%s\n' "$unit" >"$unit_dir/.$unit_file.new"
	mv -f "$unit_dir/.$unit_file.new" "$unit_dir/$unit_file"
	if [ "$mac" = yes ]; then
		start_mac
	else
		# Both owners can use Mesh. Most kernels load TUN themselves.
		if has modprobe; then modprobe tun >/dev/null 2>&1 || true; fi
		if is_device; then
			disable_updates
			forget_ports
		else
			reuse_ports
		fi
		start_linux
	fi
	echo "The agent is installed and runs as the service $service."
	if is_device; then
		if [ "$before" = "$(identity)" ]; then
			echo "This personal device is joined as before."
		else
			echo "Personal device joined."
		fi
		if [ "$mac" = no ]; then
			echo "Check local server permissions with 'sudo abyss functions'."
		fi
		echo "Use 'sudo abyss status' to see its Mesh address and peers."
	elif [ "$before" != "$(identity)" ]; then
		echo "This network device has no functions yet. An admin can switch them on in the panel."
	else
		echo "This device is joined as before. Use 'sudo abyss status' to see what it does."
		echo "To move it to another account: sudo abyss join"
	fi
}

main() {
	key='' device='' remove=no purge=no managed=no enable=no
	while [ $# -gt 0 ]; do
		arg=$1
		shift
		case $arg in
		--url)
			[ $# -gt 0 ] || die "--url needs the address of the panel"
			url=$1
			shift
			;;
		--from)
			[ $# -gt 0 ] && [ -n "$1" ] || die "--from needs the address of the binaries or a local directory"
			from=$1
			shift
			;;
		--device) device=--device ;;
		--managed) managed=yes ;;
		--enable-updates) enable=yes ;;
		--uninstall) remove=yes ;;
		--purge) purge=yes ;;
		abyss-mj1.*) key=$arg ;;
		# Not repeated: it may be a damaged key.
		*) die "unknown argument: expected --url <panel>, --from <source>, a join key (abyss-mj1.…), --device, --managed, --enable-updates, or --uninstall [--purge]" ;;
		esac
	done
	[ "$purge" = no ] || [ "$remove" = yes ] || die "--purge goes with --uninstall"
	[ "$remove" = no ] || [ -z "$key$device" ] || die "--uninstall takes no join key and no --device"
	[ -z "$device" ] || [ -z "$key" ] || die "--device takes no join key"
	unit_file=$service.service
	case $(uname -s) in
	Linux) ;;
	Darwin)
		[ -z "$key" ] || die "a Mac cannot be a server: a join key is for one"
		[ "$remove" = yes ] || device=--device
		mac=yes state_dir=$mac_state_dir unit_dir=$mac_unit_dir unit_file=$mac_label.plist log_hint=$mac_log
		;;
	*) die "the agent runs on Linux and macOS only" ;;
	esac
	[ "$(id -u)" = 0 ] || die "run it as root: … | sudo sh"
	if [ "$mac" = no ] && { [ ! -d "$systemd_dir" ] || ! has systemctl; }; then
		die "systemd is needed: this system does not run it"
	fi
	if [ "$enable$managed" != nono ]; then
		[ "$mac" = no ] && [ -z "$device" ] && [ "$remove" = no ] ||
			die "managed updates are only for Linux servers"
		[ "$enable" = no ] || { [ -z "$key" ] && [ "$managed" = no ]; } ||
			die "--enable-updates only configures an existing agent"
	fi
	umask 022
	if [ "$mac" = no ] && { has flock || [ "$enable" = yes ] || [ -e "$unit_dir/$updates.timer" ]; }; then
		exec 9>"$update_lock"
		flock -w 180 9 || die "another agent installation is in progress"
	fi
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM
	if [ "$remove" = yes ]; then
		uninstall
	elif [ "$enable" = yes ]; then
		enable_updates
	else
		install_agent
		if [ "$managed" = yes ]; then
			# Do not repeat a successful enrollment if only the updater failed.
			# An explicit subshell keeps errexit for each step of setup.
			set +e
			(set -e; trap cleanup EXIT; enable_updates)
			result=$?
			set -e
			if [ "$result" != 0 ]; then
				echo "The agent is installed. Retry --enable-updates separately." >&2
			fi
		fi
	fi
}

# Braces: a last line that was cut short is a syntax error, not a call.
{ main "$@"; }
