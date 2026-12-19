# Wail2Ban: password guessing, bans, internet logins

Read for: `src\Edr.Engine\Wail2Ban.cs`, `Native\Firewall.cs`, the `wail2ban` settings, IP helpers in `Ip` (Edr.Core).

Wail2Ban is **the only part of FreeEDR that enforces** anything. Everything else only detects.

## 1. Behaviour
* **Counts** failed network logons per address from Security **4625** (RDP, SMB, any network logon with a source
  address; a 4625 without a source address is a local logon and never counted) and **RemoteDesktopServices-RdpCoreTS 140**.
  One RDP failure logged in both places (within 3 s) counts once: each failure pairs with at most one failure from the
  other log, and the same record delivered twice (start-up replay, then the live subscription) counts once. Failures from
  the same log always count, so a fast burst of guesses reaches the threshold at its real speed.
* **Threshold**: `failCount` (5) failures within `windowSeconds` (30 min):
  * **Blocking** (`wail2ban.block = true`, default): inbound block-all firewall rule `a a a wail2ban block IP: <ip>`
    (description `Expire: <time>`), Medium "Blocked <ip> after N failed logons", Application log 1000 (1001 on failure).
  * **Report only** (`wail2ban.block = false`): Medium "Password guessing from <ip> (N failed logons)" (`kind = guess`),
    no firewall rule, no strike.
  * Below the threshold: Low "Failed network logon from <ip>" (Network & sign-ins ▸ Sign-ins & open doors, so it can be banned or trusted early).
* **Escalation**: ban length 5^strike minutes (5 min, 25 min, ~2 h, ~10 h, ~2 days, …); one strike is forgiven per 24 h
  without a new ban; capped at **90 days for public**, **7 days for private/LAN/loopback** addresses (W7). Private
  ranges: 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, 127/8, fc00::/7, fe80::/10, ::1.
* **Expiry**: every 60 s the rules are read (firewall registry store) and expired ones removed (Application log 2000).
  `never` = permanent (a user ban). Permanent bans are re-applied every minute if someone removes the rule by hand
  (only while blocking is on). A ban made while report-only is recorded with `enforce = false` ("not blocked now");
  when blocking is turned on it is blocked permanently, its record becomes `enforce = true` with a note saying so, and an
  Info event tells the user (the ban dialog says this up front).
* **More sources (2026-12-01)**: SQL Server failed sign-ins (Application **18456**, address from `[CLIENT: ...]`,
  unnamed event data kept as `Data0..n`) and OpenSSH Server (`OpenSSH/Operational` 4, `SignInRules.ParseSsh`: Failed
  password / Invalid user / Accepted ...; watched only when the log exists, `Watch.Optional`, so a PC without OpenSSH logs
  no error; installed later = watched after the next engine start) count toward the same per-address limit. A successful
  SSH sign-in from a public address is the same *Was this you?* login alert.
* **Success after failures** (`SignInWatch.FailuresBeforeSuccess`): an address with **3+ failures in 24 h** that then
  signs in (4624 type 3 / 10 or SSH, also from the LAN) → **Critical** "Signed in after N wrong passwords" (`kind:
  cracked`), once; 1-2 failures never alert.
* **Spread-out guessing** (`SignInWatch.CheckSpray`, per account): **10+ failures from 5+ addresses within 1 h** or
  **20+ from 10+ addresses within 24 h** → **Critical** "Password guessing against account X from N addresses" (`kind:
  spray`, once per account per 24 h); with blocking on, every address involved is banned (normal escalation).
* **Account lockout**: Security **4740** → **High** "Account X was locked after too many wrong passwords" (`kind: lockout`).
  When the caller computer is this PC (`SignInRules.IsLocalCaller`), it is **Info** "... wrong passwords typed at this PC"
  (`local: true`). A successful sign-in from a known VPN gateway (`state.json vpnGateways`) is **Low** "Sign-in as X
  through your VPN" (`viaVpn: true`, no question). In the tray, one *Yes, it was me* covers the same account from the same
  /24 (IPv6 /48, `SignInRules.NetworkOf`), or from the same /16 (IPv6 /32, `SignInRules.WideNetworkOf`) with the same
  network owner (RDAP, `EdrInputs.OwnerOf`; the engine looks up sign-in addresses too), for 30 days
  (`ModelBuilder.ConfirmedNetwork`). Such sign-ins are Info and pop up nothing (`App.IsQuiet`).
* Bounded: 2,000 addresses / accounts, 500 entries each, pruned with the other housekeeping.
* **Successful logins from the internet (W8)**: Security **4624** logon type 3 / 10 from a public, non-trusted address →
  **High** "Successful login as <user> from <ip> (public internet)" (once per address+user per 30 min), shown as
  *Was this you?* on Home. Each one is also recorded in state `loginSeen` (address + minute), and the next Windows log
  check drops its Sigma twin ("... Logon from Public IP") so the same sign-in is not reported twice.
* **Never banned**: this PC's own addresses (refreshed every 5 minutes; exact match, W1), `0.0.0.0`,
  `255.255.255.255`, `::`, and every trusted address/network (`exclusions.json` → `wail2ban[].cidr`; Network & sign-ins ▸ Trusted).
  A trusted network must be at least /8 (IPv4) or /16 (IPv6) (`PatternRules.MinTrustV4Bits` / `MinTrustV6Bits`, QA round 13):
  a wider one (`0.0.0.0/0`, `::/0`) would switch every ban off, so it is refused and dropped from `exclusions.json` at load.
  When the tracked-address cap (`maxTrackedIps`) is full, the address tracked longest is dropped; an address that was
  banned and comes back is tracked as new (sequence-stamped queue, QA round 13).
  "Unban and watch again" clears an address from the bans, verdicts, trusted list and strikes. Trusting an address or
  network removes every current block inside it, read from the firewall's own rules (`Firewall.BanRules`), so a block
  made seconds before is removed too.
* **Ban IP** (user verdict): an existing temporary block for the address is made permanent in place
  (`Firewall.MakePermanent`: `netsh ... set rule ... new description="Expire: never"`); it is never removed first, so
  if the firewall refuses the change the address stays blocked as before (High "Failed to block", and the dashboard
  says the ban was not done).
* netsh runs with both output streams drained in the background and a 30 s limit (`Firewall.RunBounded`): a hung
  netsh is ended and counted as failed. Automatic bans, ban expiry, the permanent-ban repair and the IPv6 RDP rules run
  on the engine's firewall worker (`Context.Enforcer`, bounded, one job per address), never on the detection loop; a
  user's ban/unban runs on the command thread with the engine gate released around netsh (architecture audit
  2026-11-15). Every firewall change that can race another one runs under one firewall gate (`Context.FirewallGate`,
  `Context.FirewallChange`; second architecture audit 2026-11-15, finding 3): an unban removes the verdict first and the
  rule second, and the permanent-ban repair checks again, under the gate and just before it re-adds a rule, that the
  verdict still exists; ban expiry checks the rule's expiry again under the gate. So an unban can no longer be undone
  by a repair that read the verdict list a moment earlier (which left a permanent rule with no verdict behind it).
* **IPv6 grouping**: failures from a public IPv6 address are counted, struck and banned per /64 network
  (`Wail2Ban.BanKey`, rule `remoteip=<net>/64`), because one subscriber holds a whole /64 and could otherwise dodge the
  count by changing address. Private / link-local IPv6 addresses, and a /64 that holds one of this PC's addresses or a
  trusted address, stay per address. Events keep the real address in `address`; `ip` is the counted key.
* **At most 2,000 bans** (`Wail2Ban.MaxActiveBans`, FreeEDR's rules including permanent ones). Past that a new attacker
  gets the Medium "Password guessing from <ip>" with `listFull` instead of a block, and a High "Wail2Ban's block list is
  full" is raised at most once an hour. A user's own *Ban IP* is always carried out.
* The engine keeps an in-memory index of its ban rules (`Firewall.KnownBans`), refreshed from the registry at every
  expiry pass (each minute) and after each netsh change, so ban checks do not re-read every firewall rule.
* **Engine restart**: the last window of 4625 refills the counters only (no events), skipping failures older than the
  address's last ban (Q11) or, in report-only mode, not newer than its last reported guessing (`state.json`
  `w2bReported`, QA round 8); the event log bookmarks resume the live subscriptions without loss.
* **IPv6 Remote Desktop** (`wail2ban.blockRdpIpv6`, off by default): rules `Block RDP IPv6 (TCP/UDP 3389)` block inbound
  RDP from every IPv6 address (failures there cannot be counted). Switching it off removes the rules.
* The installer disables **Remote Desktop - Shadow (TCP-In)** (C4). FreeEDR does not change other Remote Desktop settings.
* **Pausing** Wail2Ban stops counting and new bans; existing bans stay until they expire or are unbanned.

## 2. Data
* `data\wail2ban_strikes.txt`: `ip strikes epoch` per line (the original Wail2Ban format), written atomically, at most
  once per 30 s during attacks, flushed every minute and at shutdown.
* In memory: failures per address (sliding window, 50,000 addresses at most, oldest evicted with one warning), strikes
  (pruned when decayed to 0 and older than 7 days), the 30-minute login cache, the current ban list for `status.json`.
* Firewall rules are added and removed with `netsh advfirewall` (the address is validated first) and read from
  `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`.

## 3. Limits
With Remote Desktop on and NLA off, RDP is reachable before sign-in: Wail2Ban reports and blocks guessing and internet
logins, but cannot stop pre-authentication exploits. Keep NLA on, or limit Remote Desktop to the LAN or a VPN (owner
decision C2: NLA stays off for one client; documented).

**What Wail2Ban does not watch (2026-11-15).** It reads only Security 4625 and RdpCoreTS 140 (`Engine.Watches`), so:
* Bans need Windows Firewall to be on for the active network profile. FreeEDR does not check the profile state
  (`EnableFirewall`): with the firewall off, ban rules are added but block nothing, and no alert says so.
* Counting needs the audit policy "Logon: Failure" (4625). FreeEDR neither checks nor sets it.
* Failures that Windows does not log as 4625 *with a source address* are not counted: NTLM credential checks (4776),
  OpenSSH Server's own log (`OpenSSH/Operational`), FTP and mail servers (IIS FTP/SMTP text logs, FileZilla Server),
  web sign-ins that are not Windows authentication, SQL Server (Application 18456), MySQL/PostgreSQL, VNC servers.
* No check that a listening service is actually covered: the *Open doors* check (`Sweep.Exposure`) and Wail2Ban are not
  linked, so a port open to other networks whose failures Wail2Ban cannot see is not flagged as unprotected.
* IPv6 Remote Desktop failures are not counted (see `blockRdpIpv6`).
