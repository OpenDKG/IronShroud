// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;

// The net10.0 build of the service is the macOS launchd daemon (ironshroudd); the Windows service is
// the net10.0-windows build. Declaring it lets the platform analyzer check the Unix-only adapters.
[assembly: UnsupportedOSPlatform("windows")]

// Composition tests of the Unix daemon (tests/Ironshroud.Service.Unix.Tests).
[assembly: InternalsVisibleTo("Ironshroud.Service.Unix.Tests")]
