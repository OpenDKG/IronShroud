#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [ -n "${1:-}" ]; then
    export IRONSHROUD_DKG_HOME="$1"
fi

export IRONSHROUD_DKG_LIVE_TEST=1
dotnet test "tests/Ironshroud.Presentation.Tests/Ironshroud.Presentation.Tests.csproj" \
    -c Release -p:RestoreLockedMode=true \
    --filter "FullyQualifiedName~DkgMemoryLiveIntegrationTests"
