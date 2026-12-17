# Privacy Shield (local DNS filtering)

Privacy Shield is a local DNS policy module. A **Complete** or **Light / Partial** installation enables
it with the Strict profile and all eight catalogued sources and points the network adapters' DNS at the
local resolver (`127.0.0.1`); in a Windows **Optional** installation you choose. It runs inside the
existing `IronShroud.Service` process and listens only on loopback. Apart from that adapter DNS setting, it
does not change the hosts file, firewall rules, agent configuration or certificates.

## What is implemented

- A deterministic local DNS policy engine with:
  - Basic, Balanced and Strict profiles;
  - telemetry, ads, tracking, analytics, malware and custom categories;
  - exact and parent-suffix matching;
  - allowlist precedence over profile and custom block rules;
  - plain-domain, hosts-file, DNSMasq and wildcard list parsing;
  - IDN normalization and invalid-domain rejection.
- A small starter set of manually reviewed telemetry/advertising/tracking domains. This is not a
  third-party blocklist and is not presented as complete protection.
- A loopback DNS proxy that:
  - accepts UDP and TCP DNS queries on `127.0.0.1` and, when available, `::1`;
  - returns NXDOMAIN for blocked questions before contacting an upstream;
  - forwards allowed queries with bounded timeouts: over DNS-over-HTTPS (DoH) to a DoH upstream, and
    to a plain upstream over UDP for UDP queries and TCP for TCP queries (see *Upstream DNS* below);
  - keeps in-memory query/allowed/blocked/error counters and top blocked domains only.
- A Privacy Shield page with profile/category controls, custom allow/block lists, local list import,
  verified source catalog, resolver status, **live statistics (2-second refresh while selected)** and
  adapter DNS controls.
- A bounded local **blocked-query history** (last 1,000 entries) containing the blocked domain,
  category, timestamp and, when Windows exposes it, the requesting application name/path. It is
  stored in the service account's local profile
  (`%LOCALAPPDATA%\IronShroud\privacy-shield-blocked.jsonl` as seen by that account), never includes
  allowed queries, and has a clear action. It is deliberately not shared machine-wide because it is
  the only DNS data kept. This is the one deliberate DNS history exception; it is local and
  user-clearable. Recent blocks are refreshed every 2 seconds and can be **Allowed** or **Blocked**
  directly from the row; a **Graph** action performs a user-triggered, read-only lookup against the
  local Blackbox graph and reports Unknown when no entry/provenance is available. Allow adds the
  domain to the custom allowlist; Block removes it from the allowlist and adds it to the custom
  blocklist.
- Application attribution is best-effort: IronShroud maps the loopback UDP/TCP source port to the owning
  PID through the Windows owner tables. Protected or already-exited processes may show
  `unknown app`.
- A catalog of **eight HTTPS-only, license-labelled** sources (HaGeZi Multi PRO, HaGeZi Threat
  Intelligence Feeds (Mini), OISD Big, WindowsSpyBlocker, The Block List Project Ads and Tracking, and
  the URLhaus and phishing domain lists compiled by malware-filter). A source update downloads each
  list with a 20 MB size limit and a 3-minute request timeout, parses and normalizes domains, then
  atomically replaces the previous ruleset if at least one selected source succeeds, and names the
  sources that failed. If all fail, the previous ruleset stays. The previous rules file is retained.
  The local cap is 1,000,000 unique domains, with room reserved for the sources still to be imported.
- Licenses: HaGeZi and OISD are GPL-3.0, WindowsSpyBlocker is MIT, the two Block List Project lists are
  Unlicense, the URLhaus list is CC0-1.0 / MIT and the phishing list is CC-BY-SA-4.0. IronShroud downloads
  them from the upstream URL at runtime and does not bundle the list bytes. These licenses cover the
  lists as published; the original feeds can set their own terms. Upstream terms must be rechecked
  before relying on, adding or redistributing a list. See
  [third-party notices](../THIRD_PARTY_NOTICES.md).
- Settings and the compiled ruleset live in `%ProgramData%\IronShroud\privacy-shield.json` and
  `privacy-shield-rules.json` when the installed service runs them, so the state survives service
  reinstalls and is not hidden in the LocalSystem profile. A portable/interactive run keeps
  `%LOCALAPPDATA%\IronShroud\`; existing service data is copied to ProgramData once on first start.
  Settings contain no DNS query history; the separate bounded blocked-query history described above
  is the only DNS history.

## DNS-only boundary

Privacy Shield is **not a VPN, proxy or network gateway**. It filters DNS name resolution:

1. Adapter DNS is pointed at `127.0.0.1` in one of two ways:
   - The installed Windows service (running as LocalSystem) points adapter DNS at `127.0.0.1` itself,
     without a prompt, while Privacy Shield runs on port 53 and either automatic adapter DNS is on
     (setup turns it on when it enables Privacy Shield) or an adapter has been chosen. It changes the
     chosen adapter, or else the active default-route adapter, and checks again every 30 seconds. It
     saves a DNS backup first, keeps a fallback server behind the resolver, and makes no change when
     it finds no usable fallback.
   - Otherwise, for example in a portable run, the optional UAC helper changes the selected adapter
     after explicit elevation approval.
2. Applications send DNS questions to the Windows resolver, which now reaches IronShroud on port 53.
3. IronShroud returns NXDOMAIN for blocked names and forwards allowed questions to the upstream.
4. Applications still connect directly to the returned destination IPs; their TCP/UDP traffic does
   not pass through IronShroud.

If adapter DNS is not pointed at the resolver, normal Windows DNS bypasses Privacy Shield entirely
and the counters remain zero. The page states this explicitly: when the resolver is running but no
adapter DNS points at `127.0.0.1`, **Resolver statistics** explains that nothing uses the resolver
and points to the UAC helper. Once an adapter points at it, the adapter row shows
`127.0.0.1 · Privacy Shield` and the hint disappears as soon as the first query arrives.
Manual queries to `127.0.0.1` still work for testing, but they do not prove that system-wide
traffic is filtered.

### Browser secure DNS (DoH)

A browser switched to its own DNS-over-HTTPS provider stops asking Windows, so even a correctly
pointed adapter sees none of its queries. The page reads the Chrome and Edge
`User Data\<profile>\Preferences` files and Firefox `Profiles\<profile>\prefs.js`, and shows a
warning when a profile uses secure DNS (`dns_over_https.mode` `secure`, or `automatic` with a
custom template) or Firefox `network.trr.mode` 2 or 3. The warning names the browser and profile
and where to turn secure DNS off.

This is detection only; no browser setting is changed and nothing is written to the profile. It
does not read Windows system DoH: that applies to a configured public DNS server, and an adapter
pointed at `127.0.0.1` has no DoH template.

## What is not implemented

- A WFP callout driver, hosts-file editing or LAN-wide resolver.
- DNS-over-HTTPS, DNS-over-TLS or DNS-over-QUIC interception.
- Full per-process attribution for every query: IronShroud resolves the loopback source port through the
  Windows owner tables for **blocked** queries only. Protected or already-exited processes may show
  `unknown app`.

## Manual use

1. Start IronShroud in service mode (`IronShroud.Desktop.exe --service` or the bundled service).
2. Open **Privacy Shield**, choose a profile and optional custom rules, then click **Apply settings**.
3. Start the resolver on port **53**. Port 53 is required for normal Windows DNS; another port is
   useful only for local testing.
4. Before changing adapter DNS, note the existing DNS servers so they can be restored.
5. Use **Point adapter at resolver** on the Privacy Shield page. This turns automatic adapter DNS on for
   the selected adapter. If the installed service points it, no prompt appears; otherwise Windows
   shows its elevation prompt, and the helper saves the current values and points only that adapter
   at `127.0.0.1`/`::1`.
   Alternatively, use the explicit script:
   `.\scripts\privacy-shield-dns.ps1 -Action Save`
   `.\scripts\privacy-shield-dns.ps1 -Action Enable -InterfaceAlias "Ethernet"`
6. If the network requires corporate or VPN DNS, put that resolver in **Upstream DNS** instead of
   relying on automatic system discovery.
7. Use **Restore saved DNS** or `.\scripts\privacy-shield-dns.ps1 -Action Restore` immediately
   if resolution fails. The page button also turns automatic adapter DNS off. The script does not:
   while the installed service still has it on, it points the adapter at the resolver again within
   about 30 seconds, so turn Privacy Shield off or stop the service first.

The helper requires administrator approval for each action. The service does not invoke it; the
service's own adapter DNS changes are described under *DNS-only boundary*.

If Windows DNS is already pointed at `127.0.0.1`, the service cannot discover the old upstream.
Privacy Shield then uses a conservative public fallback (`1.1.1.1`/`9.9.9.9`) and reports it; set
the correct upstream explicitly on managed or corporate networks.

### Upstream DNS

The **Upstream DNS** field takes one or more entries, separated by commas or semicolons, which are
tried in order:

- A listed public resolver address (Cloudflare, Google, Quad9 or AdGuard, IPv4 or IPv6) without a
  port, or with port 53, is used over **DoH**, with no plain-DNS fallback for that entry. Setup uses
  `1.1.1.1, 9.9.9.9`, so after a Complete or Light install allowed queries go to Cloudflare and Quad9
  over DoH.
- An `https://` URL is a DoH endpoint; without a path, `/dns-query` is used. Prefer a URL with an IP
  address or one of the names IronShroud already has an address for (`cloudflare-dns.com`,
  `one.one.one.one`, `dns.google`, `dns.quad9.net`, `dns.adguard-dns.com`, `dns.adguard.com`).
  Another name has to be looked up with the system resolver, which can fail while the adapter points
  at IronShroud.
- Any other address, or another port, is **plain DNS** (`IP` or `IP:port`). `udp://` or `tcp://`
  before an address also forces plain DNS; either way IronShroud forwards over the transport (UDP or TCP)
  that the application used.
- DNS-over-TLS and DNS-over-QUIC upstreams are not supported, and loopback addresses are rejected.

Public resolvers that are used over DoH include:

- `1.1.1.1` or `1.0.0.1` — Cloudflare.
- `9.9.9.9` or `149.112.112.112` — Quad9.
- `94.140.14.14` or `94.140.15.15` — AdGuard DNS.

Use the DNS server provided by your VPN, corporate network or router when one is required, and enter
it in the field. An empty field does not guarantee that the current Windows DNS servers are used.
With **Encrypt upstream DNS via DoH** on (the default), IronShroud uses those system resolvers only if
they are listed public resolvers, and otherwise Cloudflare and Quad9 over DoH, so a router, VPN or
corporate resolver is not used. With it off, IronShroud uses the system resolvers (listed public ones
still over DoH), or Cloudflare and Quad9 over DoH if it finds none. The checkbox affects only an
empty field. After enabling the resolver, verify with
`Resolve-DnsName example.com -Server 127.0.0.1`; a blocked catalogued domain should return
“DNS name does not exist”.

## Safety and recovery

- A **Complete** or **Light / Partial** installation enables Privacy Shield once, during setup, with the
  Strict profile and all eight catalogued sources, and points adapter DNS at the local resolver. In a
  Windows **Optional** installation you choose whether to enable it. Updates and later starts
  never enable it by themselves.
- The elevated adapter helper preserves the previous adapter DNS servers and, when there is a real
  fallback, places them behind the local resolver. If the resolver stops answering, Windows may use
  that fallback. **DNS still resolves, but IronShroud filtering is bypassed until the resolver returns.**
- The service has a privileged failsafe that attempts to restore the saved adapter DNS on resolver
  disable, service stop or failed resolver start, using a validated machine snapshot. It cannot
  guarantee recovery on every damaged/missing snapshot or unusual corporate adapter.
- If no fallback is available or DNS fails, use **Restore saved DNS** or your original adapter
  settings; see [Firewall and DNS recovery](FIREWALL_RECOVERY.md). Do not assume that disabling the
  resolver leaves the adapter unchanged.
- Raw local DNS browsing history is not uploaded, sold or sent as a dataset to AI/DKG/Blackbox.
  **Allowed DNS questions are forwarded to the configured upstream resolver.** Public-list block
  matches stay local with source/version provenance and are not proposed to the community; only an
  evidence-bound AI Analyst indicator can enter the preview queue, and the user must explicitly
  approve Blackbox submission. See [Threat intelligence](THREAT_INTELLIGENCE.md).
- Query counters reset when the resolver restarts.

## Limitations

DNS filtering is not complete traffic filtering. It does not block hardcoded IPs, application DNS
resolvers, DoH/DoT/DoQ, VPN tunnels or answers cached before activation. A blocked query is not proof
that a completed connection was prevented. Domain sharing between telemetry and legitimate services
can cause false positives; use allow rules and verify Windows Update, Defender, certificate
revocation, activation and enterprise connectivity after enabling a strict profile.

## Verification

- `PrivacyShieldPolicyTests` cover normalization, list parsing, allow precedence and profile rules.
- `DnsProxyTests` cover query parsing, NXDOMAIN construction and blocked-query forwarding behavior.
- No test modifies the Windows DNS adapter.
