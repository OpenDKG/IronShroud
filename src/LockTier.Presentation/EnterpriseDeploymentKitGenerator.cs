// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record DeploymentKitOptions(
    string Preset,
    string FleetEndpoint,
    bool LockFirewallOn,
    bool LockPrivacyDnsOn,
    bool ForceStrictOffline,
    bool ForceOutboundPiiDlp,
    bool ForceInboundPiiDlp,
    bool EnforceApprovedMcpOnly,
    int CircuitBreakerMaxDenials,
    IReadOnlyList<string> ActiveDlpPacks,
    bool SuppressUserPrompts = false);

public sealed record GeneratedDeploymentKit(
    string ManagedPolicyJson,
    string IntunePowerShellScript,
    string JamfBashScript,
    string LinuxAnsiblePlaybook,
    string FleetDockerCompose,
    string GitHubActionsCiYaml);

/// <summary>
/// Generates sanitized, ready-to-deploy MDM / Intune / Jamf / Ansible / Fleet / CI artifacts
/// for LockTier Enterprise rollouts. Zero runtime overhead; pure deterministic template output.
/// </summary>
public static class EnterpriseDeploymentKitGenerator
{
    private const string DefaultFleetEndpoint = "https://fleet.company.internal:8443";
    private const int MaxFleetEndpointLength = 200;

    // Mirror EnterpriseManagedPolicy's fleetEndpoint limit: the generated JSON must be accepted by
    // the loader on managed endpoints instead of tripping its fail-closed rejection.
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly Regex SafeUrlRegex = new(@"^https://[A-Za-z0-9._:/-]{1,192}$", RegexOptions.Compiled);

    public static GeneratedDeploymentKit Generate(DeploymentKitOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var safeFleetUrl = SanitizeFleetUrl(options.FleetEndpoint);
        var maxDenials = Math.Clamp(options.CircuitBreakerMaxDenials, 1, 100);
        var knownPacks = EnterpriseDlpPacks.All.ToDictionary(p => p.Id, p => p.Id, StringComparer.OrdinalIgnoreCase);
        var packs = options.ActiveDlpPacks
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Select(p => knownPacks.TryGetValue(p, out var canonical) ? canonical : null)
            .Where(p => p is not null)
            .Select(p => p!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var policyObj = new
        {
            lockProtectionOn = options.LockFirewallOn,
            lockPrivacyShieldOn = options.LockPrivacyDnsOn,
            forceStrictOffline = options.ForceStrictOffline,
            suppressUserPrompts = options.SuppressUserPrompts,
            enforceCircuitBreaker = true,
            circuitBreakerMaxDenials = maxDenials,
            forceOutboundPiiDlp = options.ForceOutboundPiiDlp,
            forceInboundPiiDlp = options.ForceInboundPiiDlp,
            requireGatewayAuth = true,
            enforceApprovedMcpOnly = options.EnforceApprovedMcpOnly,
            activeDlpPacks = packs,
            fleetEndpoint = safeFleetUrl,
        };
        var policyJson = JsonSerializer.Serialize(policyObj, IndentedJson);

        var intunePs =
            """
            # LockTier Enterprise — Microsoft Intune / SCCM / NinjaOne / Datto RMM / ConnectWise Silent Install
            # Run as SYSTEM with zero user popups when suppressUserPrompts=true in managed-policy.json
            $ErrorActionPreference = 'Stop'
            $policyDir = Join-Path $env:ProgramData 'LockTier'
            New-Item -ItemType Directory -Force -Path $policyDir | Out-Null
            Copy-Item -LiteralPath '.\license.key' -Destination (Join-Path $policyDir 'license.key') -Force
            Copy-Item -LiteralPath '.\managed-policy.json' -Destination (Join-Path $policyDir 'managed-policy.json') -Force
            & '.\LockTier-Setup.exe' /silent --license-file (Join-Path $policyDir 'license.key') --policy-file (Join-Path $policyDir 'managed-policy.json')
            exit $LASTEXITCODE
            """;

        var jamfBash =
            """
            #!/bin/bash
            set -euo pipefail
            # LockTier Enterprise — macOS Jamf / Kandji / Mosyle Silent MDM Deployment Script
            install -d -m 0755 /etc/locktier
            install -m 0644 ./license.key /etc/locktier/license.key
            install -m 0644 ./managed-policy.json /etc/locktier/managed-policy.json
            ditto -x -k ./LockTier-macos.zip /Applications/
            echo "LockTier Enterprise provisioned under /etc/locktier/"
            """;

        var ansibleYaml =
            """
            # LockTier Enterprise — Linux Ansible Rollout Playbook
            - name: Deploy LockTier Enterprise on Ubuntu workstations
              hosts: engineering_workstations
              become: true
              tasks:
                - name: Ensure /etc/locktier exists
                  ansible.builtin.file:
                    path: /etc/locktier
                    state: directory
                    mode: '0755'
                - name: Provision offline ECDSA license & managed policy
                  ansible.builtin.copy:
                    src: "{{ item }}"
                    dest: "/etc/locktier/{{ item }}"
                    mode: '0644'
                  loop:
                    - license.key
                    - managed-policy.json
                - name: Create root-owned staging directory for LockTier package
                  ansible.builtin.file:
                    path: /var/lib/locktier-staging
                    state: directory
                    owner: root
                    group: root
                    mode: '0700'
                - name: Stage LockTier Debian package (checksum verified; pass -e locktier_firewall_deb_sha256=<sha256>)
                  ansible.builtin.copy:
                    src: locktier-firewall_amd64.deb
                    dest: /var/lib/locktier-staging/locktier-firewall_amd64.deb
                    owner: root
                    group: root
                    mode: '0600'
                    checksum: "sha256:{{ locktier_firewall_deb_sha256 }}"
                  register: locktier_deb_staged
                - name: Install LockTier Debian package
                  ansible.builtin.apt:
                    deb: "{{ locktier_deb_staged.dest }}"
            """;

        var fleetDocker =
            $"""
            # Self-Hosted LockTier Fleet Console (Client VPC / On-Prem)
            # Create ./locktier-fleet.env (chmod 600) containing separate least-privilege tokens:
            #   LOCKTIER_FLEET_ADMIN_TOKEN=<32-char-random-admin-token>
            #   LOCKTIER_FLEET_INGEST_TOKEN=<32-char-random-endpoint-heartbeat-token>
            docker run -d --name locktier-fleet --restart unless-stopped \
              -p 8443:8443 \
              --env-file ./locktier-fleet.env \
              -v locktier-fleet-data:/data \
              locktier-fleet:latest
            # Configure endpoints to report to: {safeFleetUrl}
            """;

        var ciYaml =
            """
            # GitHub Actions — LockTier Zero-Privilege AI & Secret PR Gate
            name: LockTier AI & Secret Scan
            on: [pull_request]
            jobs:
              locktier-scan:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - name: Install LockTier CLI (ai-only profile, pinned release)
                    env:
                      LOCKTIER_VERSION: v1.3.0
                    run: bash ./scripts/install-cli.sh --profile ai-only
                  - name: Run LT-AI-001..008 & Secret Audit
                    run: locktier scan-org . --local-audit --format md
            """;

        return new GeneratedDeploymentKit(
            policyJson,
            intunePs,
            jamfBash,
            ansibleYaml,
            fleetDocker,
            ciYaml);
    }

    private static string SanitizeFleetUrl(string? raw)
    {
        var candidate = (raw ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(candidate) ||
            candidate.Length > MaxFleetEndpointLength ||
            !SafeUrlRegex.IsMatch(candidate) ||
            !Uri.TryCreate(candidate, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            return DefaultFleetEndpoint;
        }

        return candidate;
    }
}
