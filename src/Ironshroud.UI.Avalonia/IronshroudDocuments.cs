// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using Ironshroud.Contracts;

namespace Ironshroud.UI.Avalonia;

/// <summary>One public project role shown in About. Only GitHub handles and roles are published.</summary>
public sealed record ProjectRole(string GitHubHandle, string Role, string ProfileUrl);

/// <summary>
/// Legal documents bundled into the assembly. Embedded copies keep the license, the notice and the
/// third-party list readable in an offline or single-file installation, without a browser and
/// without depending on a path next to the executable.
/// </summary>
public static class IronshroudDocuments
{
    public const string SourceUrl = ProjectLinks.Repository;

    public const string LeadMaintainerRole = "Founder & Original Creator";

    public const string CoreMaintainerRole = "Co-Founder & Core Maintainer";

    public const string SpecialThanksRole = "Community Contributor & Issue Reporter";

    public const string CoreTeamStatement = "Developed by the Ironshroud Founding Team.";

    public const string CopyrightNotice = "Copyright (C) 2026 The Ironshroud contributors";

    /// <summary>
    /// Collectively held copyright, as recorded in NOTICE and the build properties. Naming the
    /// creator does not assign copyright; that needs the owner's explicit wording.
    /// </summary>
    public const string CopyrightLine = "\u00A9 2026 The Ironshroud contributors";

    public const string LicenseName = "GNU General Public License v3.0 or later (GPL-3.0-or-later)";

    /// <summary>Compact license identifier for the About footer.</summary>
    public const string ShortLicenseName = "GPL-3.0-or-later";

    /// <summary>Confirmed by the repository owner; the public GitHub account is used, not a legal name.</summary>
    public const string CreatorLabel = "a-51-50";

    public const string ContributorsLine = "dreddster, brxtrac";

    public const string AffiliationLabel = "OpenDKG Initiative";

    public const string AffiliationUrl = "https://opendkg.org";

    /// <summary>Approved affiliation wording. It states no ownership, copyright or publishing claim.</summary>
    public const string AffiliationText =
        "Ironshroud is an independent open-source project affiliated with the OpenDKG initiative.";

    /// <summary>Original creator; credited independently of the wider core team.</summary>
    public static ProjectRole Founder { get; } =
        new("a-51-50", LeadMaintainerRole, "https://github.com/a-51-50");

    /// <summary>Core maintainers and platform leads. Platform assignments are not yet split.</summary>
    public static IReadOnlyList<ProjectRole> CoreTeam { get; } =
    [
        new("dreddster", CoreMaintainerRole, "https://github.com/dreddster"),
        new("brxtrac", CoreMaintainerRole, "https://github.com/brxtrac"),
    ];

    /// <summary>Community contributors recognized with Special Thanks.</summary>
    public static IReadOnlyList<ProjectRole> SpecialThanks { get; } =
    [
        new("hottogo", SpecialThanksRole, "https://github.com/hottogo"),
    ];

    private static readonly Lazy<string> LicenseDocument = new(() => Read("Ironshroud.Documents.LICENSE.txt"));

    private static readonly Lazy<string> NoticeDocument = new(() => Read("Ironshroud.Documents.NOTICE.txt"));

    private static readonly Lazy<string> ThirdPartyDocument =
        new(() => Read("Ironshroud.Documents.THIRD_PARTY_NOTICES.md"));

    private static readonly Lazy<string> AuthorsDocument = new(() => Read("Ironshroud.Documents.AUTHORS.md"));

    private static readonly Lazy<string> PrivacyPolicyDocument = new(() => Read("Ironshroud.Documents.PRIVACY.md"));

    public static string License => LicenseDocument.Value;

    public static string Notice => NoticeDocument.Value;

    public static string ThirdPartyNotices => ThirdPartyDocument.Value;

    public static string Authors => AuthorsDocument.Value;

    public static string PrivacyPolicy => PrivacyPolicyDocument.Value;

    /// <summary>The notice followed by the full GPL text, which is what "View license" shows.</summary>
    public static string LicenseBundle => Notice + "\n\n" + License;

    private static string Read(string resourceName)
    {
        var assembly = typeof(IronshroudDocuments).Assembly;
        using var stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            return $"The bundled document '{resourceName}' is missing from this build. " +
                   $"The license and notices are published with every release at {SourceUrl}.";
        }

        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
