// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Threat;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Controls;

namespace LockTier.UI.Avalonia;

/// <summary>Compact Avalonia Blackbox settings and log dialogs. Save is verified by re-reading.</summary>
public sealed class AvaloniaBlackboxDialogs(Func<Window?> ownerProvider)
    : IBlackboxDialogService
{
    private static readonly string[] Severities = ["info", "low", "medium", "high", "critical"];

    private static IBrush Background => LockTierDialogTheme.WindowBackground;
    private static IBrush Foreground => LockTierDialogTheme.TextPrimary;
    private static IBrush Muted => LockTierDialogTheme.TextMuted;

    public async Task ShowSettingsAsync(BlackboxDashboardClient client, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        var owner = ownerProvider();
        if (owner is null)
        {
            return;
        }

        var window = CreateWindow("Blackbox settings", 660);
        var status = new TextBlock { Text = "Loading settings…", Foreground = Muted, FontSize = 10, TextWrapping = TextWrapping.Wrap };
        var mode = new ComboBox { ItemsSource = new[] { "audit", "block" }, Width = 140 };
        var blockSeverity = new ComboBox { ItemsSource = Severities, Width = 140 };
        var discover = new CheckBox { Content = "Discover", Foreground = Foreground };
        var osv = new CheckBox { Content = "OSV lookup", Foreground = Foreground };
        var report = new CheckBox { Content = "Automatic sharing", Foreground = Foreground };
        var paths = new ObservableCollection<string>();
        var pathList = new ListBox
        {
            ItemsSource = paths,
            Height = 120,
            Background = LockTierDialogTheme.SurfaceAlt,
            BorderBrush = LockTierDialogTheme.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Classes = { "data-list" },
        };
        var pathInput = new TextBox { PlaceholderText = "Absolute file or folder path" };
        var categories = new List<CategoryControls>();
        foreach (var (key, label) in new[]
                 {
                     ("injection", "Injection"),
                     ("escalation", "Escalation"),
                     ("dependency", "Dependency"),
                     ("fileaccess", "File access"),
                     ("skill", "Skill"),
                 })
        {
            categories.Add(new CategoryControls(key, label));
        }

        JsonObject? loaded = null;
        var nativeLightweightMode = false;
        try
        {
            loaded = await client.GetSettingsAsync(cancellationToken).ConfigureAwait(true);
            Populate(loaded, mode, blockSeverity, discover, osv, report, categories, paths);
            status.Text = $"Loaded from http://127.0.0.1:9700 at {DateTimeOffset.Now:HH:mm:ss}.";
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            nativeLightweightMode = true;
            var localMode = LiteModuleRuntime.GetLocalGuardMode();
            var localPaths = LiteModuleRuntime.GetLocalProtectedPaths();
            loaded = new JsonObject
            {
                ["mode"] = localMode,
                ["block_severity"] = "high",
                ["discover"] = true,
                ["osv_lookup"] = false,
                ["report"] = false,
                ["protected_paths"] = new JsonArray(localPaths.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
            };
            Populate(loaded, mode, blockSeverity, discover, osv, report, categories, paths);
            status.Text = $"Loaded Native Agent Guard settings ({localMode}) at {DateTimeOffset.Now:HH:mm:ss} — lightweight mode (no legacy Blackbox required).";
        }

        var add = Button("Add path", false);
        var remove = Button("Remove", false);
        var close = Button("Close", false);
        var save = Button("Save and verify", true);
        add.Click += (_, _) =>
        {
            var value = pathInput.Text?.Trim() ?? string.Empty;
            if (value.Length == 0 || paths.Contains(value, StringComparer.OrdinalIgnoreCase))
            {
                return;
            }

            if (paths.Count >= 100)
            {
                status.Text = "Blackbox allows at most 100 protected paths.";
                return;
            }

            paths.Add(value);
            pathInput.Text = string.Empty;
            status.Text = "Path added locally; save and verify to persist it.";
        };
        remove.Click += (_, _) =>
        {
            if (pathList.SelectedItem is string selected)
            {
                paths.Remove(selected);
                status.Text = "Path removed locally; save and verify to persist the change.";
            }
        };
        close.Click += (_, _) => window.Close();
        save.Click += async (_, _) =>
        {
            if (loaded is null)
            {
                status.Text = "Settings are not loaded; nothing was saved.";
                return;
            }

            if (nativeLightweightMode)
            {
                var selectedMode = mode.SelectedItem?.ToString() ?? "block";
                var savedMode = LiteModuleRuntime.SetLocalGuardMode(selectedMode);
                var savedPaths = LiteModuleRuntime.SetLocalProtectedPaths(paths);
                if (savedMode && savedPaths &&
                    string.Equals(LiteModuleRuntime.GetLocalGuardMode(), selectedMode, StringComparison.OrdinalIgnoreCase))
                {
                    status.Text = $"Saved and verified locally (Native Agent Guard · {selectedMode}, {paths.Count} protected path(s)) at {DateTimeOffset.Now:HH:mm:ss}.";
                }
                else
                {
                    status.Text = "Save failed: could not persist local Native Agent Guard settings.";
                }

                return;
            }

            var patch = new JsonObject
            {
                ["mode"] = mode.SelectedItem?.ToString() ?? "audit",
                ["block_severity"] = blockSeverity.SelectedItem?.ToString() ?? "critical",
                ["discover"] = discover.IsChecked == true,
                ["osv_lookup"] = osv.IsChecked == true,
                ["report"] = report.IsChecked == true,
                ["categories"] = new JsonObject(
                    categories.ToDictionary(
                        category => category.Key,
                        category => (JsonNode?)new JsonObject
                        {
                            ["enabled"] = category.Enabled.IsChecked == true,
                            ["min_severity"] = category.Severity.SelectedItem?.ToString() ?? "info",
                        })),
                ["protected_paths"] = new JsonArray(
                    paths.Select(path => (JsonNode?)JsonValue.Create(path)).ToArray()),
            };

            try
            {
                var result = await client.SaveSettingsAsync(patch, CancellationToken.None).ConfigureAwait(true);
                if (!result.Ok || result.Settings is null)
                {
                    status.Text = "Save failed: " + (result.Errors.Count == 0
                        ? "Blackbox rejected the update."
                        : string.Join("; ", result.Errors));
                    return;
                }

                var verification = Verify(result.Settings, mode, blockSeverity, report, paths);
                if (verification is not null)
                {
                    status.Text = $"Save verification failed: {verification}";
                    return;
                }

                loaded = result.Settings;
                Populate(result.Settings, mode, blockSeverity, discover, osv, report, categories, paths);
                status.Text = $"Saved and verified at {DateTimeOffset.Now:HH:mm:ss}.";
            }
            catch (Exception exception) when (exception is
                         HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
            {
                status.Text = $"Save failed: {exception.Message}";
            }
        };

        var rows = new StackPanel { Spacing = 6 };
        foreach (var category in categories)
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("120,Auto,140") };
            row.Children.Add(new TextBlock { Text = category.Label, Foreground = Foreground, FontSize = 11, VerticalAlignment = VerticalAlignment.Center });
            category.Enabled.HorizontalAlignment = HorizontalAlignment.Left;
            Grid.SetColumn(category.Enabled, 1);
            row.Children.Add(category.Enabled);
            Grid.SetColumn(category.Severity, 2);
            row.Children.Add(category.Severity);
            rows.Children.Add(row);
        }
        var panel = new StackPanel { Spacing = 10, Margin = new Thickness(20) };
        panel.Children.Add(new SelectableTextBlock
        {
            Text = "Blackbox reads and writes only its local dashboard. Protected paths are stored by Blackbox, not LockTier.",
            Foreground = Muted,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
        });
        var settingsRow = new Grid { ColumnDefinitions = new ColumnDefinitions("140,140,Auto") };
        var modeField = Labeled("Mode", mode);
        var severityField = Labeled("Block severity", blockSeverity);
        var toggles = new WrapPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Bottom,
            Margin = new Thickness(16, 0, 0, 0),
            Children = { discover, osv, report },
        };
        discover.Margin = new Thickness(0, 0, 12, 0);
        osv.Margin = new Thickness(0, 0, 12, 0);
        settingsRow.Children.Add(modeField);
        Grid.SetColumn(severityField, 1);
        settingsRow.Children.Add(severityField);
        Grid.SetColumn(toggles, 2);
        settingsRow.Children.Add(toggles);
        panel.Children.Add(settingsRow);
        panel.Children.Add(new TextBlock { Text = "Protected paths", Foreground = Muted, FontSize = 10 });
        panel.Children.Add(pathList);
        var pathRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,8,Auto,6,Auto") };
        pathRow.Children.Add(pathInput);
        Grid.SetColumn(add, 2);
        pathRow.Children.Add(add);
        Grid.SetColumn(remove, 4);
        pathRow.Children.Add(remove);
        panel.Children.Add(pathRow);
        panel.Children.Add(new TextBlock { Text = "Categories", Foreground = Muted, FontSize = 10 });
        panel.Children.Add(rows);
        panel.Children.Add(status);
        panel.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Children = { close, save },
        });
        window.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        await window.ShowDialog(owner).ConfigureAwait(true);
        cancellationToken.ThrowIfCancellationRequested();
    }

    public async Task ShowLogAsync(string title, string text, CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return;
        }

        var window = CreateWindow(title, 760);
        var close = Button("Close", false);
        close.Click += (_, _) => window.Close();
        window.Content = new Grid
        {
            RowDefinitions = new RowDefinitions("*,Auto"),
            Children =
            {
                new ScrollViewer
                {
                    Padding = new Thickness(16),
                    Content = new SelectableTextBlock
                    {
                        Text = text,
                        Foreground = Foreground,
                        FontFamily = new FontFamily("Consolas"),
                        FontSize = 11,
                        TextWrapping = TextWrapping.NoWrap,
                    },
                },
                new StackPanel
                {
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Margin = new Thickness(16, 0, 16, 12),
                    Children = { close },
                },
            },
        };
        await window.ShowDialog(owner).ConfigureAwait(true);
        cancellationToken.ThrowIfCancellationRequested();
    }

    public async Task<ThreatShareEnqueueRequest?> PromptManualThreatIndicatorAsync(
        CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return null;
        }

        var window = CreateWindow("Add threat indicator", 560, 520);
        var typeBox = new ComboBox
        {
            ItemsSource = ThreatShareVocabulary.IndicatorTypes,
            SelectedItem = "domain",
            Width = 140,
        };
        var valueBox = new TextBox
        {
            PlaceholderText = "e.g. c2.bad-host.net, https://bad-host.net, 198.51.100.10 or SHA-256",
        };
        var reasonBox = new ComboBox
        {
            ItemsSource = ThreatShareVocabulary.PublishableReasons,
            SelectedItem = "command-and-control",
            Width = 200,
        };
        var contextBox = new ComboBox
        {
            ItemsSource = ThreatShareVocabulary.ReportableContexts,
            SelectedItem = "fetched-by-tool",
            Width = 170,
        };
        var severityBox = new ComboBox
        {
            ItemsSource = ThreatShareVocabulary.Severities,
            SelectedItem = "high",
            Width = 120,
        };
        var detailBox = new TextBox
        {
            PlaceholderText = "Optional local note explaining how you verified this indicator (never sent)",
        };
        var confirmed = new CheckBox
        {
            Content = "I verified reproducible malicious behavior for this indicator",
            Foreground = Foreground,
        };
        var status = new TextBlock
        {
            Text = "The indicator is validated locally and queued for review. Nothing is sent until you press Share or Send now.",
            Foreground = Muted,
            FontSize = 10,
            TextWrapping = TextWrapping.Wrap,
        };

        ThreatShareEnqueueRequest? result = null;
        var cancel = Button("Cancel", false);
        var add = Button("Add to queue", true);
        cancel.Click += (_, _) => window.Close();
        add.Click += (_, _) =>
        {
            if (confirmed.IsChecked != true)
            {
                status.Text = "Confirm that you verified reproducible malicious behavior before queueing.";
                return;
            }

            var type = typeBox.SelectedItem?.ToString() ?? "domain";
            var rawValue = valueBox.Text?.Trim() ?? string.Empty;
            var normalized = ThreatShareVocabulary.Normalize(type, rawValue);
            if (normalized is null)
            {
                status.Text = "Invalid or unshareable indicator (private/reserved IPs, local domains, filenames and URL paths/queries are rejected).";
                return;
            }

            var reason = reasonBox.SelectedItem?.ToString() ?? "command-and-control";
            var context = contextBox.SelectedItem?.ToString() ?? "fetched-by-tool";
            var severity = severityBox.SelectedItem?.ToString() ?? "high";
            var detail = string.IsNullOrWhiteSpace(detailBox.Text)
                ? "Operator-verified indicator added manually."
                : detailBox.Text.Trim();

            var assessment = ThreatShareVocabulary.EvaluatePublicationEligibility(
                type,
                normalized,
                reason,
                ThreatShareEvidenceClass.ReproducibleAttackArtifact,
                ThreatShareProofGrade.Reproduced,
                listDerived: false);
            if (assessment.Eligibility < ThreatSharePublicationEligibility.NeedsOperatorReview)
            {
                status.Text = assessment.Explanation;
                return;
            }

            var categoryRefusal = ThreatSharePreflight.CategoryRefusal(type, normalized, detail);
            if (categoryRefusal is not null)
            {
                status.Text = $"Cannot share: {categoryRefusal}.";
                return;
            }

            var id = ThreatShareVocabulary.BuildId(type, normalized);
            var novelty = ThreatShareCli.InspectLocalGraphNovelty(id);
            if (novelty is ThreatShareNoveltyStatus.KnownVerified or
                ThreatShareNoveltyStatus.Disputed or
                ThreatShareNoveltyStatus.Revoked)
            {
                status.Text = $"Indicator is already marked '{novelty}' in the local Blackbox graph and cannot be submitted.";
                return;
            }

            result = new ThreatShareEnqueueRequest
            {
                IndicatorType = type,
                Value = normalized,
                Reason = reason,
                Context = context,
                Source = ThreatShareSource.Operator,
                Detail = detail,
                ObservedUtc = DateTimeOffset.UtcNow,
                Severity = severity,
                EvidenceClass = ThreatShareEvidenceClass.ReproducibleAttackArtifact,
                ProofGrade = ThreatShareProofGrade.Reproduced,
                PublicationEligibility = assessment.Eligibility,
                NoveltyStatus = novelty,
                EligibilityReasonCode = assessment.ReasonCode,
                EligibilityExplanation = assessment.Explanation,
            };
            window.Close();
        };

        var row1 = new WrapPanel { Orientation = Orientation.Horizontal };
        var typeField = Labeled("Indicator type", typeBox);
        typeField.Margin = new Thickness(0, 0, 12, 0);
        var severityField = Labeled("Severity", severityBox);
        row1.Children.Add(typeField);
        row1.Children.Add(severityField);

        var row2 = new WrapPanel { Orientation = Orientation.Horizontal };
        var reasonField = Labeled("Reason", reasonBox);
        reasonField.Margin = new Thickness(0, 0, 12, 0);
        var contextField = Labeled("Context", contextBox);
        row2.Children.Add(reasonField);
        row2.Children.Add(contextField);

        var panel = new StackPanel { Spacing = 10, Margin = new Thickness(20) };
        panel.Children.Add(new SelectableTextBlock
        {
            Text = "Queue an independently verified IOC for manual community reporting. Public DNS resolvers, private IPs, trackers, shared hosting and already-known entries are rejected locally.",
            Foreground = Muted,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(row1);
        panel.Children.Add(Labeled("Value", valueBox));
        panel.Children.Add(row2);
        panel.Children.Add(Labeled("Local note (not published)", detailBox));
        panel.Children.Add(confirmed);
        panel.Children.Add(status);
        panel.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Children = { cancel, add },
        });
        window.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        await window.ShowDialog(owner).ConfigureAwait(true);
        cancellationToken.ThrowIfCancellationRequested();
        return result;
    }

    public async Task<ThreatShareVerifyRequest?> PromptVerifyThreatCandidateAsync(
        ThreatShareCandidate candidate,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        var owner = ownerProvider();
        if (owner is null)
        {
            return null;
        }

        var window = CreateWindow("Verify indicator for sharing", 560, 490);
        var reasonBox = new ComboBox
        {
            ItemsSource = ThreatShareVocabulary.PublishableReasons,
            SelectedItem = ThreatShareVocabulary.IsPublishableReason(candidate.Reason)
                ? candidate.Reason
                : "command-and-control",
            Width = 200,
        };
        var contextBox = new ComboBox
        {
            ItemsSource = ThreatShareVocabulary.ReportableContexts,
            SelectedItem = ThreatShareVocabulary.ReportableContexts.Contains(candidate.Context, StringComparer.Ordinal)
                ? candidate.Context
                : "fetched-by-tool",
            Width = 170,
        };
        var severityBox = new ComboBox
        {
            ItemsSource = ThreatShareVocabulary.Severities,
            SelectedItem = ThreatShareVocabulary.NormalizeSeverity(candidate.Severity),
            Width = 120,
        };
        var detailBox = new TextBox
        {
            Text = candidate.Detail,
            PlaceholderText = "Optional local verification note (never sent)",
        };
        var confirmed = new CheckBox
        {
            Content = "I verified reproducible malicious behavior for this indicator",
            Foreground = Foreground,
        };
        var status = new TextBlock
        {
            Text = "Verifying marks this indicator ready for manual review; nothing is sent until you press Share or Send now.",
            Foreground = Muted,
            FontSize = 10,
            TextWrapping = TextWrapping.Wrap,
        };

        ThreatShareVerifyRequest? result = null;
        var cancel = Button("Cancel", false);
        var verify = Button("Mark verified", true);
        cancel.Click += (_, _) => window.Close();
        verify.Click += (_, _) =>
        {
            if (confirmed.IsChecked != true)
            {
                status.Text = "Confirm that you verified reproducible malicious behavior before promoting this indicator.";
                return;
            }

            var reason = reasonBox.SelectedItem?.ToString() ?? "command-and-control";
            var context = contextBox.SelectedItem?.ToString() ?? "fetched-by-tool";
            var severity = severityBox.SelectedItem?.ToString() ?? "high";
            var detail = detailBox.Text?.Trim() ?? string.Empty;

            var assessment = ThreatShareVocabulary.EvaluatePublicationEligibility(
                candidate.IndicatorType,
                candidate.Value,
                reason,
                ThreatShareEvidenceClass.ReproducibleAttackArtifact,
                ThreatShareProofGrade.Reproduced,
                listDerived: false);
            if (assessment.Eligibility < ThreatSharePublicationEligibility.NeedsOperatorReview)
            {
                status.Text = assessment.Explanation;
                return;
            }

            var categoryRefusal = ThreatSharePreflight.CategoryRefusal(candidate.IndicatorType, candidate.Value, detail);
            if (categoryRefusal is not null)
            {
                status.Text = $"Cannot share: {categoryRefusal}.";
                return;
            }

            result = new ThreatShareVerifyRequest
            {
                Id = candidate.Id,
                Reason = reason,
                Context = context,
                Severity = severity,
                Detail = detail,
            };
            window.Close();
        };

        var row = new WrapPanel { Orientation = Orientation.Horizontal };
        var reasonField = Labeled("Reason", reasonBox);
        reasonField.Margin = new Thickness(0, 0, 12, 0);
        var contextField = Labeled("Context", contextBox);
        contextField.Margin = new Thickness(0, 0, 12, 0);
        var severityField = Labeled("Severity", severityBox);
        row.Children.Add(reasonField);
        row.Children.Add(contextField);
        row.Children.Add(severityField);

        var panel = new StackPanel { Spacing = 10, Margin = new Thickness(20) };
        panel.Children.Add(new SelectableTextBlock
        {
            Text = $"{candidate.TypeLabel}: {candidate.Value}",
            Foreground = Foreground,
            FontSize = 13,
            FontWeight = FontWeight.SemiBold,
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(new SelectableTextBlock
        {
            Text = "AI Analyst suggestions stay local until you classify the threat reason, select an agent observation context, and confirm reproducible evidence.",
            Foreground = Muted,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(row);
        panel.Children.Add(Labeled("Local note (not published)", detailBox));
        panel.Children.Add(confirmed);
        panel.Children.Add(status);
        panel.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Children = { cancel, verify },
        });
        window.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        await window.ShowDialog(owner).ConfigureAwait(true);
        cancellationToken.ThrowIfCancellationRequested();
        return result;
    }

    private static string? Verify(
        JsonObject settings,
        ComboBox mode,
        ComboBox severity,
        CheckBox report,
        ObservableCollection<string> paths)
    {
        if ((ReadString(settings, "mode") ?? "audit") != (mode.SelectedItem?.ToString() ?? "audit"))
        {
            return "mode did not persist.";
        }

        if ((ReadString(settings, "block_severity") ?? "critical") !=
            (severity.SelectedItem?.ToString() ?? "critical"))
        {
            return "block severity did not persist.";
        }

        if (ReadBool(settings, "report", false) != (report.IsChecked == true))
        {
            return "automatic sharing did not persist.";
        }

        var savedPaths = (settings["protected_paths"] as JsonArray)?
            .Select(node => node?.GetValue<string>() ?? string.Empty)
            .ToArray() ?? [];
        return savedPaths.SequenceEqual(paths, StringComparer.OrdinalIgnoreCase)
            ? null
            : "protected paths did not persist exactly.";
    }

    private static void Populate(
        JsonObject settings,
        ComboBox mode,
        ComboBox severity,
        CheckBox discover,
        CheckBox osv,
        CheckBox report,
        IReadOnlyList<CategoryControls> categories,
        ObservableCollection<string> paths)
    {
        var severities = (settings["severity_order"] as JsonArray)?
            .Select(node => node?.GetValue<string>())
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Cast<string>()
            .ToArray() ?? Severities;

        mode.SelectedItem = ReadString(settings, "mode") ?? "audit";
        severity.ItemsSource = severities;
        severity.SelectedItem = ReadString(settings, "block_severity") ?? "critical";
        discover.IsChecked = ReadBool(settings, "discover", true);
        osv.IsChecked = ReadBool(settings, "osv_lookup", true);
        report.IsChecked = ReadBool(settings, "report", false);

        var categoryRoot = settings["categories"] as JsonObject;
        foreach (var category in categories)
        {
            var node = categoryRoot?[category.Key] as JsonObject;
            category.Enabled.IsChecked = node is null || ReadBool(node, "enabled", true);
            category.Severity.ItemsSource = severities;
            category.Severity.SelectedItem = ReadString(node, "min_severity") is { Length: > 0 } value
                ? value
                : "info";
        }

        paths.Clear();
        if (settings["protected_paths"] is JsonArray array)
        {
            foreach (var node in array)
            {
                if (node?.GetValue<string>() is { Length: > 0 } value && !paths.Contains(value))
                {
                    paths.Add(value);
                }
            }
        }
    }

    private static string? ReadString(JsonObject? obj, string key) =>
        obj?[key] is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    private static bool ReadBool(JsonObject? obj, string key, bool fallback) =>
        obj?[key] is JsonValue value && value.TryGetValue<bool>(out var result) ? result : fallback;

    public Task ShowAgentGraphWindowAsync(
        IReadOnlyList<BlackboxGraphThreat> threats,
        int total,
        IReadOnlyDictionary<string, int> categoryTotals,
        string stateText,
        string summaryText,
        CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return Task.CompletedTask;
        }

        var window = CreateWindow("LockTier Agent & Threat Graph", 980, 680);
        var close = Button("Close", true);
        close.Click += (_, _) => window.Close();

        var graph = new ThreatGraphControl
        {
            Height = 420,
            Threats = threats,
            Total = total,
            CategoryTotals = categoryTotals,
            StateText = stateText,
            TextBrush = Foreground,
            MutedBrush = Muted,
            SurfaceBrush = LockTierDialogTheme.Surface,
            BorderBrush = LockTierDialogTheme.Border,
            AccentBrush = LockTierDialogTheme.Accent,
            HubFillBrush = LockTierDialogTheme.SurfaceAlt,
        };

        var recentLines = threats.Count == 0
            ? "No verified graph indicators synced yet. Click 'Sync now' in Agent Protection to populate the local graph."
            : string.Join('\n', threats.Take(25).Select(t =>
                $"[{t.Category}] {t.Identifier} ({t.Severity}) — {t.Source}"));

        var recentBox = new SelectableTextBlock
        {
            Text = recentLines,
            FontSize = 11,
            Foreground = Foreground,
            TextWrapping = TextWrapping.Wrap,
        };

        var root = new StackPanel { Spacing = 10, Margin = new Thickness(18) };
        root.Children.Add(new SelectableTextBlock
        {
            Text = "LockTier Agent & Threat Graph (Thin-Relay Local View)",
            FontSize = 15,
            FontWeight = FontWeight.SemiBold,
            Foreground = Foreground,
        });
        root.Children.Add(new SelectableTextBlock
        {
            Text = string.IsNullOrWhiteSpace(summaryText)
                ? $"Synced indicators: {total:N0} · State: {stateText} (zero-Node lightweight mode)"
                : summaryText,
            FontSize = 11,
            Foreground = Muted,
            TextWrapping = TextWrapping.Wrap,
        });
        root.Children.Add(new Border
        {
            Background = LockTierDialogTheme.Surface,
            BorderBrush = LockTierDialogTheme.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(8),
            Child = graph,
        });
        root.Children.Add(new Border
        {
            Background = LockTierDialogTheme.SurfaceAlt,
            BorderBrush = LockTierDialogTheme.Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10),
            MaxHeight = 140,
            Child = new ScrollViewer
            {
                Content = recentBox,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            },
        });
        root.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Children = { close },
        });

        window.Content = new ScrollViewer
        {
            Content = root,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        };

        return window.ShowDialog(owner);
    }

    private static StackPanel Labeled(string label, Control control)
    {
        var panel = new StackPanel { Spacing = 4 };
        panel.Children.Add(new TextBlock { Text = label, Foreground = Muted, FontSize = 10 });
        panel.Children.Add(control);
        return panel;
    }

    private static Window CreateWindow(string title, int width, int height = 700) => new()
    {
        Title = title,
        Width = width,
        Height = height,
        MinHeight = 320,
        WindowStartupLocation = WindowStartupLocation.CenterOwner,
        Background = Background,
        Foreground = Foreground,
    };

    private static Button Button(string label, bool primary)
    {
        var button = new Button
        {
            Content = label,
            MinWidth = 96,
            Padding = new Thickness(12, 6),
            CornerRadius = new CornerRadius(6),
        };
        if (primary)
        {
            button.Classes.Add("primary");
        }

        return button;
    }

    private sealed class CategoryControls(string key, string label)
    {
        public string Key { get; } = key;

        public string Label { get; } = label;

        public CheckBox Enabled { get; } = new()
        {
            Content = "Enabled",
            Foreground = Foreground,
            FontSize = 10,
        };

        public ComboBox Severity { get; } = new() { Width = 140 };
    }
}
