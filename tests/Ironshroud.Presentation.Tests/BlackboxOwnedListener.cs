// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts.Modules;

namespace Ironshroud.Presentation.Tests;

/// <summary>
/// Listener inspector for tests that exercise Blackbox writes: reports the dashboard port as owned
/// by a Blackbox runtime, so the client's owner check passes on every OS (Windows fails closed
/// without an inspector).
/// </summary>
internal sealed class BlackboxOwnedListener : ILoopbackListenerInspector
{
    public static BlackboxOwnedListener Instance { get; } = new();

    public ModuleListenerOwner? FindOwner(Uri endpoint) =>
        new(4242, "python.exe", @"C:\Users\me\.blackbox\venv\python.exe", "python -m blackbox.dashboard");
}
