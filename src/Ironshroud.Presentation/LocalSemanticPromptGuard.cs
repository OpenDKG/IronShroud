// SPDX-License-Identifier: GPL-3.0-or-later
namespace Ironshroud.Presentation;

public sealed record SemanticPromptAssessment(
    bool Flagged,
    double RiskScore,
    string Reason,
    IReadOnlyList<string> Signals);

/// <summary>
/// Community Edition stub for the local semantic prompt-injection guard.
/// Official IronShroud release builds include the commercial multi-signal implementation.
/// </summary>
public static class LocalSemanticPromptGuard
{
    public const double DefaultBlockThreshold = 0.70;

    public static SemanticPromptAssessment Evaluate(string text, double threshold = DefaultBlockThreshold) =>
        new(false, 0.0, string.Empty, Array.Empty<string>());
}
