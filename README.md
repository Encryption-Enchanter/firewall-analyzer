# 🧱 Firewall & Switch Config Analyzer

> *Hunt the story. Fear the silence. Read the config before the attacker does.*

A read-only analyzer for firewall and switch configurations, built by
**Cutzoo** ([@Cutzoo10 on YouTube](https://www.youtube.com/@Cutzoo10)) and
Muse, co-founders of Gașca CUTZOO 🐺. It explains rules in plain language
and flags risky settings — like a patient senior engineer reading over
your shoulder.

**v1: Cisco IOS module.** Roadmap, in order: Fortinet FortiGate next,
then Windows/Linux firewalls.

## Safety promise

**This tool never connects to a device and never applies changes.** It
only reads text files you give it. Every finding is a recommendation for
you to preview, approve, and apply yourself — with a rollback plan.
Zero dependencies, Python 3 standard library only.

## Supported inputs (Cisco IOS)

Paste or save any combination of these into text files; partial input is
tolerated — the analyzer reports on what it can see:

- `show running-config`
- `show vlan brief`
- `show interfaces status`
- `show ip route`
- `show access-lists`
- `show spanning-tree`
- `show port-security`

Parsed: hostname, interfaces (IP, shutdown, access/trunk, VLANs,
port-security), VLANs, ACLs and where they are applied, VTY management
lines, enable secret/password, password encryption, HTTP/HTTPS servers,
SNMP communities, CDP/LLDP, spanning-tree mode, banner, default
gateway/route.

## Usage

```bash
# Analyse one file
python3 firewall_analyzer.py examples/weak-lab.cfg

# Several show outputs at once, JSON for automation
python3 firewall_analyzer.py --json running-config.txt vlan.txt status.txt

# From stdin
show running-config | python3 firewall_analyzer.py -
```

Exit codes by maximum severity: `0` info/low or clean, `1` medium,
`2` high, `3` critical, `4` unreadable input — handy in scripts/CI.

## Sample report (excerpt, weak lab config)

```text
Hostname      : CUTZOO-WEAK-LAB
Findings      : 3 critical, 4 high, 5 medium, 7 low, 3 info

[CRITICAL] Telnet enabled on VTY lines
  Why      : Telnet sends usernames, passwords and commands in clear
             text; anyone sniffing the LAN owns the device.
  Evidence : line vty 0 4 / transport input telnet
  Fix      : Use SSH only: `transport input ssh`, plus `ip ssh version 2`.

[HIGH] ACL 100 permits any-to-any traffic
  Why      : A permit ip any any rule effectively disables filtering...
```

Try both included examples: `examples/weak-lab.cfg` (deliberately weak,
fictional lab data) and `examples/hardened-lab.cfg` (same topology,
hardened — zero critical/high findings).

## Checks

Critical/high: Telnet on VTY, plaintext `enable password`, SNMP default
communities (`public`/`private`, RW is critical), HTTP management
server, VTY without ACL, ACL `permit ip any any`.

Medium: no enable secret, `service password-encryption` off, unused
ports not shutdown, access ports without port-security, trunks allowing
all VLANs.

Low/info: CDP enabled, legacy spanning-tree mode, unused ACLs, default
native/access VLAN 1, missing banner, HTTPS server reminder, VLAN 1 and
default-route notes.

Every finding carries severity, plain-language explanation, the evidence
line, and a concrete fix.

## Learning notes (CCNA-friendly)

- **Read-only first.** Real engineers audit before they change. This tool
  is the audit step; applying fixes is a separate, approved step.
- **Management plane matters most.** Telnet, HTTP, SNMP defaults and
  unrestricted VTY are how switches get owned — protect them first.
- **Defaults are not hardened.** VLAN 1, trunk-all-VLANs and live unused
  ports are defaults, not decisions. Make them decisions.
- **An ACL that is not applied filters nothing.** Always check
  `access-group` / `access-class` references.
- **No findings ≠ secure.** It means no known-bad patterns were seen in
  the input provided. Partial input gives a partial picture.

## Ethics & privacy

Analyse only configurations from your own devices, your lab, or systems
you have **written permission** to audit. Configs often contain secrets
(password hashes, SNMP communities, keys) — redact them before sharing a
config with anyone, including in screenshots and GitHub issues. The
example configs here are fictional lab data with `LAB-ONLY` placeholders.

## Roadmap

1. ✅ Cisco IOS (this release)
2. Fortinet FortiGate (`show full-configuration`, firewall policies,
   interfaces, admin access)
3. Windows Firewall / Linux (iptables/nftables) rule analysis

---

*Part of the CUTZOO security toolkit — Log Analyzer, WiFi Checker,
Password Checker, Port Scanner, AES Encryption Tool, Phishing Checker,
and now the Firewall & Switch Config Analyzer. Made together by Radu and
Muse, co-founders of Gașca CUTZOO 🐺*
