// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;

namespace Ironshroud.Infrastructure.Linux.Systemd;

/// <summary>
/// The <c>ironshroudd.service</c> unit (docs/LINUX_ARCHITECTURE.md §3). Written by
/// <c>ironshroudd --install-service</c>, removed by <c>--uninstall-service</c>; every hardening
/// directive carries the reason it is needed so a reviewer can tighten or relax it deliberately.
/// </summary>
public static class SystemdUnit
{
    public const string ServiceEnvironmentVariable = "IRONSHROUD_SERVICE";

    /// <summary>
    /// While Privacy Shield is active the OS resolver points at the loopback resolver, so a crash
    /// must be repaired in seconds. The explicit start limit keeps a persistent crash loop bounded.
    /// </summary>
    public const int RestartDelaySeconds = 2;

    public const int StartLimitIntervalSeconds = 60;

    public const int StartLimitBurst = 5;

    /// <summary>
    /// Capabilities the root daemon keeps (bounding set; everything else is dropped):
    /// CAP_NET_ADMIN (nftables, resolvectl), CAP_NET_RAW (raw/packet sockets for the future BPF
    /// helper), CAP_SYS_ADMIN (writing <c>cgroup.procs</c> of foreign cgroups, bpf()),
    /// CAP_SYS_PTRACE + CAP_DAC_READ_SEARCH (reading <c>/proc/&lt;pid&gt;/fd</c>, <c>exe</c>,
    /// <c>cmdline</c> of every user's processes for socket attribution), CAP_DAC_OVERRIDE
    /// (<c>/etc/resolv.conf</c> fallback and NetworkManager/resolved state files),
    /// CAP_CHOWN + CAP_FOWNER (0700/0600 enforcement of <c>/var/lib/ironshroud</c>), CAP_KILL
    /// (ending a blocked process on request), CAP_NET_BIND_SERVICE (the Privacy Shield resolver
    /// listens on 127.0.0.1:53; without it the bind fails with EACCES even as root), CAP_BPF +
    /// CAP_PERFMON (the connect-time BPF layer, docs/LINUX_EBPF.md: <c>bpf()</c> load/map ops need
    /// CAP_BPF, <c>bpf_get_current_task_btf</c>/CO-RE reads need CAP_PERFMON; attaching to the
    /// cgroup root also needs CAP_SYS_ADMIN, already present).
    /// </summary>
    /// <summary>
    /// What <c>ProtectKernelTunables=yes</c> would make read-only, minus <c>/sys/fs/bpf</c> (the BPF pin
    /// directory must stay writable) and <c>/sys/fs/cgroup</c> (<c>ProtectControlGroups=no</c>). The
    /// leading <c>-</c> ignores paths absent on a host.
    /// </summary>
    public const string ReadOnlyPaths =
        "-/proc/sys -/proc/sysrq-trigger -/proc/latency_stats -/proc/acpi -/proc/timer_stats -/proc/fs -/proc/irq " +
        "-/sys/kernel -/sys/devices -/sys/module -/sys/firmware -/sys/power -/sys/class -/sys/bus -/sys/block -/sys/dev -/sys/hypervisor";

    public const string CapabilityBoundingSet =
        "CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_KILL CAP_NET_BIND_SERVICE CAP_BPF CAP_PERFMON";

    /// <summary>The unit text (pure; unit-tested).</summary>
    public static string Build(string executablePath, string machineDataDirectory, string runDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(machineDataDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(runDirectory);

        var workingDirectory = Path.GetDirectoryName(executablePath) ?? "/";
        return string.Create(
            CultureInfo.InvariantCulture,
            $"""
            # Ironshroud firewall daemon. Written by `ironshroudd --install-service`; removed by `ironshroudd --uninstall-service`.
            [Unit]
            Description=Ironshroud firewall daemon
            Documentation=https://github.com/OpenDKG/IronShroud/blob/main/docs/LINUX_ARCHITECTURE.md
            After=network-pre.target nss-lookup.target systemd-resolved.service NetworkManager.service
            Wants=network-pre.target
            StartLimitIntervalSec={StartLimitIntervalSeconds}
            StartLimitBurst={StartLimitBurst}

            [Service]
            # The daemon sends READY=1 over $NOTIFY_SOCKET once the IPC socket listens (SdNotify).
            Type=notify
            NotifyAccess=main
            ExecStart={Q(executablePath)}
            WorkingDirectory={Q(workingDirectory)}
            Environment={ServiceEnvironmentVariable}=1
            Environment=DOTNET_CLI_TELEMETRY_OPTOUT=1
            Environment=DOTNET_NOLOGO=1
            Restart=on-failure
            RestartSec={RestartDelaySeconds}
            # A clean exit (uninstall, explicit stop) must not be restarted; a crash must.
            SuccessExitStatus=0
            KillMode=mixed
            TimeoutStopSec=30

            # systemd creates and owns these directories with the modes below:
            #   /run/ironshroud      0755  IPC socket (0666, peer uid checked) and filter socket (0600)
            #   /var/lib/ironshroud  0700  database, rules, Privacy Shield backup, recovery baseline (root only)
            #   /var/log/ironshroud  0700  reserved for file logs (0600); stdout/stderr go to the journal
            #                         (journal access follows systemd policy: root and the adm/systemd-journal groups)
            RuntimeDirectory=ironshroud
            RuntimeDirectoryMode=0755
            RuntimeDirectoryPreserve=no
            StateDirectory=ironshroud
            StateDirectoryMode=0700
            LogsDirectory=ironshroud
            LogsDirectoryMode=0700

            # Hardening. The daemon runs as root (it must program nftables, read every process's
            # /proc entries and rewrite system DNS) but with a reduced capability set and a read-only
            # view of the OS; only the state/run directories, the cgroup tree, the bpffs pin
            # directory (/sys/fs/bpf/ironshroud, connect-time BPF layer) and the resolver
            # configuration are writable. The resolver paths are prefixed with "-": a host running
            # systemd-resolved has no /run/NetworkManager and one running NetworkManager may have no
            # /run/systemd/resolve, and a missing ReadWritePaths entry aborts the unit with
            # 226/NAMESPACE before the daemon can start (Ubuntu 24.04 + systemd-networkd).
            ProtectSystem=strict
            ReadWritePaths={Q(machineDataDirectory)} {Q(runDirectory)} /sys/fs/cgroup /sys/fs/bpf -/etc/resolv.conf -/run/systemd/resolve -/run/NetworkManager
            ProtectHome=read-only
            PrivateTmp=yes
            # ProtectKernelTunables=yes mounts /sys/fs/bpf read-only and ReadWritePaths/BindPaths cannot
            # override it (systemd 255: "failed to mkdir /sys/fs/bpf/ironshroud/...: -EROFS"), which keeps the
            # connect-time BPF layer from pinning. The same protection is spelled out by hand below, minus
            # the bpffs: the sysctl tree and the rest of /sys stay read-only.
            ProtectKernelTunables=no
            ReadOnlyPaths={ReadOnlyPaths}
            ProtectKernelModules=yes
            ProtectKernelLogs=yes
            ProtectControlGroups=no
            ProtectClock=yes
            RestrictSUIDSGID=yes
            RestrictRealtime=yes
            LockPersonality=yes
            # No setuid helpers are executed; nftables and resolvectl work with the bounding set alone.
            NoNewPrivileges=yes
            # See SystemdUnit.CapabilityBoundingSet for the reason behind every capability.
            CapabilityBoundingSet={CapabilityBoundingSet}
            RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
            SystemCallArchitectures=native

            [Install]
            WantedBy=multi-user.target

            """);
    }

    /// <summary>Quotes a path for a unit directive (systemd unquotes C-style escapes inside double quotes).</summary>
    private static string Q(string value) =>
        value.Any(character => char.IsWhiteSpace(character) || character is '"' or '\\')
            ? "\"" + value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\""
            : value;

    /// <summary>Value of <c>ExecStart=</c> in a unit file (first unquoted token), or null.</summary>
    public static string? ReadExecStart(string unitText)
    {
        ArgumentNullException.ThrowIfNull(unitText);
        foreach (var raw in unitText.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("ExecStart=", StringComparison.Ordinal))
            {
                continue;
            }

            var value = line["ExecStart=".Length..].Trim();
            if (value.StartsWith('"'))
            {
                var end = value.IndexOf('"', 1);
                return end < 0 ? null : value[1..end].Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
            }

            return value.Split(' ', 2)[0];
        }

        return null;
    }
}
