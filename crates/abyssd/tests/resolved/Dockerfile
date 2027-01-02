# A system with systemd-resolved and polkit, for names.sh.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    systemd systemd-resolved dbus polkitd iproute2 util-linux libnss-resolve \
  && useradd --system --user-group --no-create-home --shell /bin/false abyssd \
  && systemctl mask systemd-networkd systemd-logind getty.target console-getty.service
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
