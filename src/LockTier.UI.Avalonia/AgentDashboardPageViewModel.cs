// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Default landing page: local AI agent protection, guard decisions and findings.
/// It shares <see cref="AgentsPageViewModel"/> with Agent Protection and Agent Activity, so the
/// dashboard never loads a second copy of the same Blackbox audit.
/// </summary>
public sealed class AgentDashboardPageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private readonly LockTierNeuralDashboardPageViewModel? _neural;

    public AgentDashboardPageViewModel(
        AgentsPageViewModel agents,
        LockTierNeuralDashboardPageViewModel? neural = null)
        : base("Agent Dashboard", "Guard decisions, agent activity and findings", "\uE9D9")
    {
        AgentActivity = agents;
        _neural = neural;
        if (_neural is not null)
        {
            _neural.PropertyChanged += OnDependencyPropertyChanged;
        }

        AgentActivity.Security.PropertyChanged += OnDependencyPropertyChanged;
    }

    public AgentsPageViewModel AgentActivity { get; }

    public bool IsNativeNeuralAgentGuardActive =>
        _neural?.IsNeuralOn == true && !AgentActivity.Security.BlackboxModeIsOff;

    public string NativeNeuralAgentGuardBadge
    {
        get
        {
            if (AgentActivity.Security.BlackboxModeIsOff)
            {
                return "AGENT GUARD: OFF";
            }

            if (_neural is null || !_neural.IsNeuralOn)
            {
                return "NEURAL PRE-EXEC: OFF";
            }

            return AgentActivity.Security.BlackboxModeIsBlock
                ? "NEURAL PRE-EXEC: BLOCK"
                : "NEURAL PRE-EXEC: AUDIT";
        }
    }

    public string NativeNeuralAgentGuardTooltip =>
        "Layer 13 Native Neural Agent Guard evaluates multi-step MCP & agent tool behavior in ~2–3 ms before execution (zero Python/Node required), running first alongside lightweight Blackbox & OriginTrail DKG thin-relays.";

    public void Activate() => AgentActivity.Activate();

    public void Deactivate() => AgentActivity.Deactivate();

    public void Dispose()
    {
        if (_neural is not null)
        {
            _neural.PropertyChanged -= OnDependencyPropertyChanged;
        }

        AgentActivity.Security.PropertyChanged -= OnDependencyPropertyChanged;
    }

    private void OnDependencyPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        OnPropertyChanged(nameof(IsNativeNeuralAgentGuardActive));
        OnPropertyChanged(nameof(NativeNeuralAgentGuardBadge));
    }
}
