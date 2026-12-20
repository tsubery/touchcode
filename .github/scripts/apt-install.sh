#!/bin/sh
# Installs Debian/Ubuntu packages on GitHub runners (sudo) and in Gitea's
# act_runner containers (often root without sudo). Packages that do not exist
# on this release (e.g. libasound2t64 on older Ubuntu) are skipped.
set -eu
SUDO=""
if [ "$(id -u)" != 0 ]; then SUDO=sudo; fi
$SUDO apt-get update -qq
available=""
for pkg in "$@"; do
  if apt-cache show "$pkg" >/dev/null 2>&1; then
    available="$available $pkg"
  else
    echo "skipping $pkg: not available here"
  fi
done
# shellcheck disable=SC2086
DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq --no-install-recommends $available
