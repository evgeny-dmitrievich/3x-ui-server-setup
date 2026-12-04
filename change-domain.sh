#!/usr/bin/env bash
# PROJECT_VERSION=2.9.6-test-service-checks
set -Eeuo pipefail
exec /usr/local/sbin/3x-ui-stack-manager change-domain "$@"
