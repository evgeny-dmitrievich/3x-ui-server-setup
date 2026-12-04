#!/usr/bin/env bash
# PROJECT_VERSION=2.9.10-test-domain-to-ip
set -Eeuo pipefail
exec /usr/local/sbin/3x-ui-stack-manager change-domain "$@"
