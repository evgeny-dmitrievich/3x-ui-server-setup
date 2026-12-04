#!/usr/bin/env bash
# PROJECT_VERSION=2.9.9-test-host-sni-fix
set -Eeuo pipefail
exec /usr/local/sbin/3x-ui-stack-manager change-domain "$@"
