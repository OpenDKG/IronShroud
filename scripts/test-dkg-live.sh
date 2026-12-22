#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [ -n "${1:-}" ]; then
    export LOCKTIER_DKG_HOME="$1"
fi

export LOCKTIER_DKG_LIVE_TEST=1
dotnet test "tests/LockTier.Presentation.Tests/LockTier.Presentation.Tests.csproj" \
    -c Release -p:RestoreLockedMode=true \
    --filter "FullyQualifiedName~DkgMemoryLiveIntegrationTests"
