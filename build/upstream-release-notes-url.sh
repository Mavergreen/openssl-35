#!/bin/sh
# platform: host-agnostic
#   usage: upstream-release-notes-url.sh <upstream-version>      (bare: 3.5.10)
#          Prints where upstream's notes for one OpenSSL version live; shipyard's upstream-notes.sh
#          links it from our release notes when a release ships a NEW upstream.
set -eu
printf 'https://github.com/openssl/openssl/blob/openssl-%s/CHANGES.md\n' "${1:?usage: upstream-release-notes-url.sh <upstream-version>}"
