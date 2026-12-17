// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Core;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia;

/// <summary>
/// Step-by-step Enterprise Deployment &amp; Architecture Guide for IT administrators
/// (offline ECDSA license provisioning, MDM silent rollout, GPO managed-policy.json,
/// self-hosted Fleet Console Docker/Windows setup, and Shadow AI org scanning).
/// </summary>
public sealed class EnterpriseGuidePageViewModel : PageViewModel
{
    public EnterpriseGuidePageViewModel()
        : base("Deployment Guide", "Step-by-step IT setup for silent MDM rollout, Managed Policy & Fleet Console", "D")
    {
    }

    public string MachineLicensePath => IronshroudLicenseVerifier.DefaultMachineLicensePath();
    public string ManagedPolicyPath => EnterpriseManagedPolicy.DefaultPolicyPath();

    public string SilentInstallWindowsCmd =>
        "Ironshroud-Setup.exe /silent --license-file \"C:\\deploy\\license.key\" --policy-file \"C:\\deploy\\managed-policy.json\"";

    public string ManagedPolicySampleJson =>
        """
        {
          "lockProtectionOn": true,
          "lockPrivacyShieldOn": true,
          "enforceCircuitBreaker": true,
          "circuitBreakerMaxDenials": 5,
          "forceOutboundPiiDlp": true,
          "forceInboundPiiDlp": true,
          "requireGatewayAuth": true,
          "fleetEndpoint": "https://fleet.company.internal:8443",
          "fleetToken": "<strong-32-char-bearer-token>"
        }
        """;

    public string FleetDockerCmd =>
        "docker run -d --name ironshroud-fleet -p 8443:8443 -v ironshroud_fleet:/data -e IRONSHROUD_FLEET_TOKEN=\"<strong-32-char-secret>\" ironshroud-fleet:latest";

    public string OrgScanCmd =>
        "ironshroud scan-org C:\\repos --json > shadow-ai-audit.json";
}
