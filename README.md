# 🧱 Firewall & Switch Config Analyzer

> *Hunt the story. Fear the silence. Read the config before the attacker does.*

A read-only analyzer for firewall and switch configurations, built by
**Cutzoo** ([@Cutzoo10 on YouTube](https://www.youtube.com/@Cutzoo10)) and
Muse, co-founders of Gașca CUTZOO 🐺. It explains rules in plain language
and flags risky settings — like a patient senior engineer reading over
your shoulder.

**v2 complete: Cisco IOS + Fortinet FortiGate + Windows Firewall +
Linux (iptables/nftables)**, with vendor auto-detection. Roadmap done,
in the order Radu chose: Cisco first, Fortinet next, Windows/Linux last.

## Safety promise

**This tool never connects to a device and never applies changes.** It
only reads text files you give it. Every finding is a recommendation for
you to preview, approve, and apply yourself — with a rollback plan.
Zero dependencies, Python 3 standard library only. Partial input is
tolerated: the analyzer reports on what it can see.

## Supported inputs

Format is auto-detected; override with `--vendor cisco|fortinet|windows|linux`.

**Cisco IOS** — any combination of `show running-config`, `show vlan
brief`, `show interfaces status`, `show ip route`, `show access-lists`,
`show spanning-tree`, `show port-security`.

**Fortinet FortiGate** — FortiOS config export (`show full-configuration`
or backup `.conf`): `config firewall policy`, `config system interface`,
`config system admin`, `config system global`, `config vpn ssl settings`,
address/service objects.

**Windows Firewall** — `netsh advfirewall firewall show rule name=all verbose`
output.

**Linux** — `iptables-save`, `iptables -L -n -v`, or `nft list ruleset`.

## Usage

```bash
# Auto-detect format from the file
python3 firewall_analyzer.py examples/fortinet-weak-lab.cfg
python3 firewall_analyzer.py examples/windows-weak-lab.txt
python3 firewall_analyzer.py examples/linux-weak-lab.txt
python3 firewall_analyzer.py examples/weak-lab.cfg        # Cisco

# Force a vendor, JSON for automation
python3 firewall_analyzer.py --vendor fortinet --json backup.conf

# From stdin
netsh advfirewall firewall show rule name=all verbose | python3 firewall_analyzer.py -
```

Exit codes by maximum severity: `0` info/low or clean, `1` medium,
`2` high, `3` critical, `4` unreadable input — handy in scripts/CI.

## Examples

Weak vs hardened fictional lab configs for every vendor (no real
credentials, `LAB-ONLY` placeholders):

| Vendor | Weak example | Hardened example |
|---|---|---|
| Cisco IOS | `examples/weak-lab.cfg` | `examples/hardened-lab.cfg` |
| Fortinet | `examples/fortinet-weak-lab.cfg` | `examples/fortinet-hardened-lab.cfg` |
| Windows | `examples/windows-weak-lab.txt` | `examples/windows-hardened-lab.txt` |
| Linux | `examples/linux-weak-lab.txt` | `examples/linux-hardened-lab.txt` |

Demo: the weak FortiGate scores 3 critical / 5 high (any-any policy,
Telnet + management on WAN, SSL VPN from any source); the hardened one
has zero critical/high/medium. Weak Windows flags an inbound allow-any
rule plus RDP/SMB open to any; weak Linux flags INPUT policy ACCEPT,
SSH/Telnet open to the world and a final any-any ACCEPT. Hardened
Windows/Linux examples come back clean.

## Checks

**Cisco:** Telnet on VTY, plaintext `enable password`, SNMP default
communities, HTTP management, VTY without ACL, ACL `permit ip any any`,
unused ports not shutdown, access ports without port-security, trunks
allowing all VLANs, CDP, legacy STP, default VLAN 1, unused ACLs.

**Fortinet:** any-any accept policies, service `ALL`, accept policies
without logging, disabled policies left behind, management
(https/ssh/telnet/http/snmp) on WAN interfaces, Telnet/HTTP admin,
default `admin` account, admins without trusted hosts or MFA (info),
SSL VPN from any source, WAN-initiated policies to any destination.

**Windows:** inbound allow-any rules, any-port inbound, no program
restriction, RDP/SMB/Telnet/RPC/WinRM open to any remote address, rules
active on the Public profile, disabled firewall profiles.

**Linux:** INPUT/FORWARD default policy ACCEPT (iptables + nftables),
any-any ACCEPT, SSH open to the world, Telnet/SMB/RDP open, very broad
port ranges, no final DROP/REJECT rule.

Every finding carries severity, plain-language explanation, the evidence
line, and a concrete fix.

## Learning notes (CCNA + Fortinet friendly)

- **Read-only first.** Real engineers audit before they change. This tool
  is the audit step; applying fixes is a separate, approved step.
- **Management plane matters most.** Telnet, HTTP, SNMP defaults,
  unrestricted VTY and WAN management are how devices get owned.
- **Any-any is not a policy.** On every vendor, all/any/ALL on both
  sides means filtering does not exist. Scope source, destination, service.
- **Defaults are not hardened.** VLAN 1, trunk-all-VLANs, default admin,
  INPUT policy ACCEPT — defaults, not decisions. Make them decisions.
- **Logging is evidence.** An accept rule without logging (Fortinet
  `logtraffic`, Cisco ACL `log`) cannot be audited after an incident.
- **No findings ≠ secure.** It means no known-bad patterns were seen in
  the input provided. Partial input gives a partial picture.

## Ethics & privacy

Analyse only configurations from your own devices, your lab, or systems
you have **written permission** to audit. Configs often contain secrets
(password hashes, SNMP communities, keys, VPN settings) — redact them
before sharing a config with anyone, including in screenshots and GitHub
issues. The example configs here are fictional lab data.

## Roadmap

1. ✅ Cisco IOS
2. ✅ Fortinet FortiGate
3. ✅ Windows Firewall / Linux (iptables/nftables)

Complete. Future ideas live in the CUTZOO Future Arsenal list.

---

*Part of the CUTZOO security toolkit — Log Analyzer, WiFi Checker,
Password Checker, Port Scanner, AES Encryption Tool, Phishing Checker,
and the Firewall & Switch Config Analyzer. Made together by Radu and
Muse, co-founders of Gașca CUTZOO 🐺*
