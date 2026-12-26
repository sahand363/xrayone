#!/bin/bash
# ipsiphon-hideroute.sh — XRay One "ipsiphon" WireGuard model: installs HideRoute
# (github.com/icubaby/HideRoute, hide.me WireGuard + microsocks per netns) from its
# upstream GitHub at a pinned commit and applies XRay One's own patch to core/netns.sh.
# HideRoute itself is NOT shipped with XRay One (its license is all-rights-reserved):
# this script only downloads it from upstream and patches it.
#
#   ipsiphon-hideroute.sh stage <dir> <patchfile>   download + verify + patch into <dir> (no system change)
#   ipsiphon-hideroute.sh install <patchfile>       stage, then run upstream scripts/install.sh from the
#                                                   patched tree (installs to /opt/hideroute), verify
#   ipsiphon-hideroute.sh verify [netns.sh]         exit 0 only when both patches are in place
#   ipsiphon-hideroute.sh uninstall                 stop every hideroute@ unit, remove HideRoute
#
# Our patch (2 parts, marked [hark-patch]):
#   1. kill switch: microsocks runs as 'nobody'; 'nobody' may leave the netns only via lo or the
#      WireGuard iface (out the veth only ESTABLISHED replies); no global route_localnet=1.
#   2. DNS: port-53 from 'nobody' is DNAT'ed to hide.me's in-tunnel resolver (follows reconnects).
set -eu
COMMIT=8b17b6aabb46d094b3bbaa5b771b0b700946bb7e
URL="https://codeload.github.com/icubaby/HideRoute/tar.gz/$COMMIT"
# sha256 of the upstream files at $COMMIT (hashes only, no upstream code)
SUMS='b42a870fe54feaa679caabe233e0c1647be79a5910cc200136ef8289147ea810  bin/hm
d5f0dfecd71397e710087543cb1141ecb70c41963b7f8999d7312313fd0cc2d0  core/common.sh
2586eeff7e974d3da4a5bc7e0b4adff2cba0cae2df60e1ea1733f56c0da4e488  core/netns.sh
4f36042d520218c42ffb0d4fac9057943d962ebbc78816864bf87780d73ce71c  core/service.sh
a67ba8b594b54fb96d4d30f55fbbded6bccf3a07f779d1f4f293e58e87c36c14  modules/accounts.sh
1a12ca832310ce13cbdc58a6778888dfce48c4581ebade1d13761be2f3f2b495  modules/locations.sh
8d91c0e2c1b466ee54b2cd0b746914711aad91bed03f4d76ce2762250deaecf6  modules/tools.sh
46ec581ef811a1b42cadbee75667987d18bd49bedc052f36979be87f8005e615  modules/uninstall.sh
879899e8b7207195e9492b305d0d4b7f676970deaa350f2f6c46035c87c6627e  modules/watchdog.sh
0b5661add1475d08e696237810d70e8020152239b5cd27dfb13148360c516fb3  scripts/install.sh'
# core/netns.sh after our patch
PATCHED_SUM=e152f98fb0d1ad4f826ed3b0b475d4d80fee9ed102465ea84640b370bf88c5f3
DEST=/opt/hideroute

say() { echo "[ipsiphon] $*"; }
die() { echo "[ipsiphon] ERROR: $*" >&2; exit 1; }

# verify <netns.sh>: both patch parts present, the global route_localnet gone
verify() {
  local f="${1:-$DEST/core/netns.sh}"
  [ -f "$f" ] || die "$f not found"
  grep -q '\[hark-patch\] kill switch' "$f" || die "kill-switch patch missing in $f"
  grep -q -- '--uid-owner nobody -o "${VETH_NS}" -j REJECT' "$f" || die "kill-switch REJECT rule missing in $f"
  grep -q 'setpriv --reuid=nobody' "$f" || die "microsocks is not started as nobody in $f"
  grep -q '^dns_redirect_loop()' "$f" || die "DNS redirect patch missing in $f"
  grep -q '^    dns_redirect_loop &' "$f" || die "DNS redirect loop is not started in $f"
  if grep -qE '^[[:space:]]*sysctl -w net\.ipv4\.conf\.all\.route_localnet=1' "$f"; then
    die "global route_localnet=1 still set in $f"
  fi
  say "patches verified: $f"
}

stage() {
  local dir="$1" patchf="$2"
  [ -s "$patchf" ] || die "patch file $patchf missing"
  command -v curl >/dev/null || die "curl is needed"
  command -v patch >/dev/null || { export DEBIAN_FRONTEND=noninteractive; apt-get install -y -qq patch >/dev/null; }
  rm -rf "$dir"; mkdir -p "$dir"
  say "downloading HideRoute ${COMMIT:0:7} from upstream GitHub"
  curl -fsSL --retry 2 -m 120 "$URL" | tar -xz -C "$dir" --strip-components=1 || die "download failed"
  (cd "$dir" && echo "$SUMS" | sha256sum -c --quiet -) || die "upstream files do not match commit ${COMMIT:0:7}"
  (cd "$dir" && patch -p1 --forward --quiet < "$patchf") || die "patch did not apply"
  echo "$PATCHED_SUM  $dir/core/netns.sh" | sha256sum -c --quiet - || die "patched netns.sh has an unexpected checksum"
  verify "$dir/core/netns.sh"
  say "staged in $dir"
}

install_hr() {
  local patchf="$1" tmp
  [ "$(id -u)" = 0 ] || die "run as root"
  if [ -f "$DEST/core/netns.sh" ]; then
    # already installed (maybe by hand): never overwrite, only check it
    verify "$DEST/core/netns.sh"
    say "HideRoute already installed in $DEST: left as it is"
    return 0
  fi
  tmp=$(mktemp -d /tmp/ipsiphon-hr.XXXXXX)
  trap 'rm -rf "$tmp"' EXIT
  stage "$tmp/src" "$patchf"
  say "running upstream installer (deps, hide.me client, /opt/hideroute, units)"
  bash "$tmp/src/scripts/install.sh" </dev/null | sed -e 's/\x1b\[[0-9;]*m//g'
  verify "$DEST/core/netns.sh"
  {
    echo "# XRay One ipsiphon: HideRoute $COMMIT from upstream GitHub, patched by XRay One"
    echo "# (kill switch + DNS redirect in core/netns.sh). 'hm' menu 'Update HideRoute' would drop the patch."
  } > "$DEST/PATCH-xray-one.md"
  say "installed"
}

uninstall_hr() {
  [ "$(id -u)" = 0 ] || die "run as root"
  local id
  for u in $(systemctl list-units --all --plain --no-legend 'hideroute@*' 2>/dev/null | awk '{print $1}'); do
    systemctl disable --now "$u" >/dev/null 2>&1 || true
  done
  systemctl disable --now hideroute-watchdog.timer >/dev/null 2>&1 || true
  for pf in /var/lib/hideroute/loc_*.port; do
    [ -f "$pf" ] || continue
    id=$(basename "$pf" | sed 's/loc_\([0-9]*\)\.port/\1/')
    [ -x "$DEST/core/netns.sh" ] && "$DEST/core/netns.sh" stop "$id" >/dev/null 2>&1 || true
  done
  for ns in $(ip netns list 2>/dev/null | awk '/^hr_/{print $1}'); do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  iptables -t nat -D POSTROUTING -s 10.200.0.0/16 ! -d 10.200.0.0/16 -j MASQUERADE 2>/dev/null || true
  iptables -D FORWARD -s 10.200.0.0/16 -j ACCEPT 2>/dev/null || true
  iptables -D FORWARD -d 10.200.0.0/16 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
  rm -f /etc/systemd/system/hideroute@.service /etc/systemd/system/hideroute-watchdog.service \
        /etc/systemd/system/hideroute-watchdog.timer /etc/systemd/system/multi-user.target.wants/hideroute@*.service \
        /etc/systemd/system/timers.target.wants/hideroute-watchdog.timer /usr/local/bin/hm /run/hideroute_*.sock
  systemctl daemon-reload
  rm -rf /etc/netns/hr_* /opt/hide.me /etc/hideroute /var/lib/hideroute /var/log/hideroute "$DEST"
  say "HideRoute removed"
}

case "${1:-}" in
  stage) stage "${2:?dir}" "${3:?patch file}" ;;
  install) install_hr "${2:?patch file}" ;;
  verify) verify "${2:-}" ;;
  uninstall) uninstall_hr ;;
  *) echo "usage: $0 stage <dir> <patch> | install <patch> | verify [netns.sh] | uninstall"; exit 2 ;;
esac
