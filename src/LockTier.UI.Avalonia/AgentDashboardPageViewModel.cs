// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Default landing page: local AI agent protection, guard decisions and findings.
/// It shares <see cref="AgentsPageViewModel"/> with Agent Protection and Agent Activity, so the
/// dashboard never loads a second copy of the same Blackbox audit.
/// </summary>
public sealed class AgentDashboardPageViewModel : PageViewModel, IActivatablePage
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

    public bool IsNativeNeuralAgentGuardActive => _neural?.IsNeuralOn == true;

    public string NativeNeuralAgentGuardBadge
    {
        get
        {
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
        "Layer 13 Native Neural Agent Guard evaluates 12-step MCP tool trajectories & Post-ToolOutput prompt injections in ~2 ms before execution (zero Python/Node required), alongside optional Blackbox & OriginTrail DKG thin relays.";

    public void Activate() => AgentActivity.Activate();

    public void Deactivate() => AgentActivity.Deactivate();

    private void OnDependencyPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        OnPropertyChanged(nameof(IsNativeNeuralAgentGuardActive));
        OnPropertyChanged(nameof(NativeNeuralAgentGuardBadge));
    }
}
