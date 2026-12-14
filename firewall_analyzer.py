#!/usr/bin/env python3
"""
Firewall & Switch Config Analyzer — CUTZOO edition.

Read-only analysis of network device configurations and `show` outputs.
It explains rules in plain language and flags risky settings.

SAFETY PROMISE: this tool NEVER connects to a device and NEVER applies
changes. It only reads text files you give it. Any fix is a recommendation
for you to preview, approve, and apply yourself, with a rollback plan.

v2 complete: Cisco IOS, Fortinet FortiGate, Windows Firewall and Linux
(iptables/nftables) modules, with vendor auto-detection (--vendor to
override).

Ethical use: analyse only configurations from your own devices, your lab,
or systems you have written permission to audit. Configs can contain
secrets — redact passwords and keys before sharing a config with anyone.
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass, field, asdict

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Exit code by maximum severity found.
EXIT_BY_SEVERITY = {"info": 0, "low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Finding:
    severity: str
    check: str
    title: str
    explanation: str
    evidence: str
    recommendation: str


@dataclass
class Interface:
    name: str
    description: str = ""
    ip_address: str = ""
    shutdown: bool = False
    switchport_mode: str = ""          # access / trunk / ""
    access_vlan: str = ""
    trunk_allowed_vlans: str = ""
    trunk_native_vlan: str = ""
    port_security: bool = False
    access_group_in: str = ""
    access_group_out: str = ""
    lines: list = field(default_factory=list)


@dataclass
class Device:
    vendor: str = "cisco-ios"
    hostname: str = ""
    interfaces: list = field(default_factory=list)
    vlans: dict = field(default_factory=dict)          # id -> name
    acls_defined: dict = field(default_factory=dict)   # name/number -> [lines]
    acls_referenced: set = field(default_factory=set)
    vty_blocks: list = field(default_factory=list)     # dicts
    has_config: bool = False
    enable_secret: bool = False
    enable_password_plaintext: bool = False
    password_encryption: bool = False
    http_server: bool = False
    https_server: bool = False
    snmp_communities: list = field(default_factory=list)  # (name, ro/rw, line)
    cdp_enabled: bool = False
    lldp_enabled: bool = False
    stp_mode: str = ""
    banner: bool = False
    default_gateway: str = ""
    default_route: str = ""
    interface_status: dict = field(default_factory=dict)  # normalised name -> status


# ---------------------------------------------------------------- parsing

def _norm_iface(name):
    """Normalise Gi0/1 / GigabitEthernet0/1 / Fa0/2 etc. for matching."""
    n = name.strip().lower()
    for short, long_ in (("gi", "gigabitethernet"), ("fa", "fastethernet"),
                         ("te", "tengigabitethernet"), ("se", "serial"),
                         ("vl", "vlan"), ("po", "port-channel")):
        if n.startswith(short) and not n.startswith(long_):
            return long_ + n[len(short):]
    return n


def parse_cisco_ios(text):
    dev = Device()
    lines = text.splitlines()
    current_iface = None
    current_acl = None
    current_vty = None

    if re.search(r"(?im)^\s*hostname\s+\S+", text) or \
       re.search(r"(?im)^interface\s+\S+", text):
        dev.has_config = True

    for raw in lines:
        line = raw.rstrip()
        s = line.strip()
        low = s.lower()
        if not s:
            continue

        # --- block boundaries -------------------------------------------
        m = re.match(r"(?i)^interface\s+(\S+)", s)
        if m:
            current_iface = Interface(name=m.group(1))
            dev.interfaces.append(current_iface)
            current_acl = None
            current_vty = None
            continue
        m = re.match(r"(?i)^ip access-list\s+(?:standard|extended)\s+(\S+)", s)
        if m:
            current_acl = m.group(1)
            dev.acls_defined.setdefault(current_acl, [])
            current_iface = None
            current_vty = None
            continue
        m = re.match(r"(?i)^line\s+vty\s+(.+)$", s)
        if m:
            current_vty = {"range": m.group(1), "transport": "",
                           "access_class": "", "lines": [s]}
            dev.vty_blocks.append(current_vty)
            current_iface = None
            current_acl = None
            continue
        if s == "!":
            current_iface = None
            current_acl = None
            current_vty = None
            continue

        # --- inside interface block -------------------------------------
        if current_iface is not None and line[:1] in (" ", "\t"):
            current_iface.lines.append(s)
            if low.startswith("description "):
                current_iface.description = s[12:].strip()
            elif low.startswith("ip address "):
                current_iface.ip_address = s[11:].strip()
            elif low == "shutdown":
                current_iface.shutdown = True
            elif low == "no shutdown":
                current_iface.shutdown = False
            elif low.startswith("switchport mode "):
                current_iface.switchport_mode = low.split()[-1]
            elif low.startswith("switchport access vlan "):
                current_iface.access_vlan = low.split()[-1]
            elif low.startswith("switchport trunk allowed vlan"):
                current_iface.trunk_allowed_vlans = s.split("vlan", 1)[-1].strip()
            elif low.startswith("switchport trunk native vlan "):
                current_iface.trunk_native_vlan = low.split()[-1]
            elif "port-security" in low and not low.startswith("no "):
                current_iface.port_security = True
            elif low.startswith("ip access-group "):
                parts = s.split()
                if len(parts) >= 4:
                    dev.acls_referenced.add(parts[2])
                    if parts[3].lower() == "in":
                        current_iface.access_group_in = parts[2]
                    else:
                        current_iface.access_group_out = parts[2]
            continue

        # --- inside named ACL block --------------------------------------
        if current_acl is not None and line[:1] in (" ", "\t"):
            if re.match(r"(?i)^\d*\s*(permit|deny)\b", s):
                dev.acls_defined[current_acl].append(s)
            continue

        # --- inside line vty block ---------------------------------------
        if current_vty is not None and line[:1] in (" ", "\t"):
            current_vty["lines"].append(s)
            if low.startswith("transport input"):
                current_vty["transport"] = low.replace("transport input", "").strip()
            elif low.startswith("access-class "):
                parts = s.split()
                if len(parts) >= 2:
                    current_vty["access_class"] = parts[1]
                    dev.acls_referenced.add(parts[1])
            continue

        # --- global config lines -----------------------------------------
        m = re.match(r"(?i)^hostname\s+(\S+)", s)
        if m:
            dev.hostname = m.group(1)
        elif low.startswith("enable secret"):
            dev.enable_secret = True
        elif low.startswith("enable password"):
            dev.enable_password_plaintext = True
        elif low == "service password-encryption":
            dev.password_encryption = True
        elif low == "ip http server":
            dev.http_server = True
        elif low == "no ip http server":
            dev.http_server = False
        elif low == "ip http secure-server":
            dev.https_server = True
        elif low.startswith("snmp-server community "):
            parts = s.split()
            if len(parts) >= 3:
                access = parts[3].upper() if len(parts) >= 4 else "RO"
                dev.snmp_communities.append((parts[2], access, s))
        elif low == "cdp run":
            dev.cdp_enabled = True
        elif low == "no cdp run":
            dev.cdp_enabled = False
        elif low == "lldp run":
            dev.lldp_enabled = True
        elif low.startswith("spanning-tree mode "):
            dev.stp_mode = low.split()[-1]
        elif low.startswith("banner motd") or low.startswith("banner login"):
            dev.banner = True
        elif low.startswith("ip default-gateway "):
            dev.default_gateway = s.split()[-1]
        elif re.match(r"(?i)^ip route 0\.0\.0\.0 0\.0\.0\.0\s+\S+", s):
            dev.default_route = s.split()[-1]
        elif re.match(r"(?i)^access-list\s+\S+\s+(permit|deny)\b", s):
            parts = s.split()
            dev.acls_defined.setdefault(parts[1], []).append(s)
        elif low.startswith("access-class "):
            parts = s.split()
            if len(parts) >= 2:
                dev.acls_referenced.add(parts[1])

        # --- show vlan brief ---------------------------------------------
        m = re.match(r"^(\d{1,4})\s+(\S+)\s+(active|act/unsup|suspended)\b", s)
        if m:
            dev.vlans[m.group(1)] = m.group(2)

        # --- show interfaces status --------------------------------------
        m = re.match(r"^(\S+)\s+.*?\b(connected|notconnect|disabled|err-disabled)\b", s)
        if m and re.search(r"\d+/\d+", m.group(1)):
            dev.interface_status[_norm_iface(m.group(1))] = m.group(2)

        # --- show ip route ------------------------------------------------
        m = re.search(r"(?i)gateway of last resort is\s+(\S+)", s)
        if m:
            dev.default_gateway = dev.default_gateway or m.group(1)

        # --- show spanning-tree -------------------------------------------
        m = re.search(r"(?i)spanning tree enabled protocol\s+(\S+)", s)
        if m and not dev.stp_mode:
            dev.stp_mode = m.group(1)

    return dev


# ---------------------------------------------------------------- checks

def analyze(dev):
    f = []

    def add(sev, check, title, expl, evidence, rec):
        f.append(Finding(sev, check, title, expl, evidence, rec))

    if dev.has_config:
        if dev.enable_password_plaintext:
            add("critical", "enable-password-plaintext",
                "Enable password stored in plaintext/reversible form",
                "`enable password` is not properly hashed; anyone who reads the "
                "config can recover the privileged password.",
                "enable password ...",
                "Use `enable secret` (strong hash) and remove `enable password`.")
        if not dev.enable_secret and not dev.enable_password_plaintext:
            add("medium", "no-enable-secret",
                "No enable secret configured",
                "Privileged EXEC mode has no enable password protection in this config.",
                "(no enable secret line found)",
                "Set `enable secret <strong-password>` (stored as a hash).")
        if not dev.password_encryption:
            add("medium", "no-password-encryption",
                "service password-encryption is off",
                "Line/user passwords in the config are readable in clear text. "
                "Note: this service is weak obfuscation, but off is worse.",
                "(no service password-encryption line found)",
                "Enable `service password-encryption`; prefer hashed secrets everywhere.")
        if dev.http_server:
            add("high", "http-server",
                "HTTP management server enabled (clear text)",
                "`ip http server` exposes device management over unencrypted HTTP; "
                "credentials and config cross the network readable.",
                "ip http server",
                "Disable with `no ip http server`; if web management is required, "
                "use `ip http secure-server` (HTTPS) restricted by ACL.")
        elif dev.https_server:
            add("info", "https-server",
                "HTTPS management server enabled",
                "Web management uses HTTPS. Make sure it is restricted to "
                "management hosts with an ACL.",
                "ip http secure-server",
                "Restrict with `ip http access-class <acl>` if not already done.")
        for name, access, line in dev.snmp_communities:
            if name.lower() in ("public", "private"):
                add("critical" if access == "RW" else "high",
                    "snmp-default-community",
                    f"SNMP default community '{name}' ({access})",
                    "Default SNMP community strings are public knowledge; "
                    + ("RW access allows changing the device config remotely."
                       if access == "RW" else
                       "RO access leaks full device/interface information."),
                    line,
                    "Remove default communities; use SNMPv3 with authPriv, or at "
                    "minimum a long random community restricted by ACL.")
        if dev.cdp_enabled:
            add("low", "cdp-enabled",
                "CDP enabled globally",
                "CDP advertises device model, IOS version and addresses to "
                "neighbours — useful recon for an attacker on the LAN.",
                "cdp run",
                "Disable CDP on user-facing ports (`no cdp enable`) or globally "
                "if you do not rely on it.")
        if not dev.banner:
            add("info", "no-banner",
                "No login/MOTD banner",
                "A banner stating authorised use only supports legal/policy "
                "enforcement. It is not a technical control.",
                "(no banner motd/login found)",
                "Add a short authorised-use banner.")
        if dev.stp_mode and dev.stp_mode in ("pvst", "ieee"):
            add("low", "stp-legacy-mode",
                f"Spanning-tree mode is legacy ({dev.stp_mode})",
                "Legacy PVST converges slowly (30-50s) after topology changes.",
                f"spanning-tree mode {dev.stp_mode}",
                "Consider `spanning-tree mode rapid-pvst` after testing.")

    # VTY / management access
    for vty in dev.vty_blocks:
        transport = vty["transport"] or "(default: telnet+ssh depending on image)"
        if "telnet" in vty["transport"] or "all" in vty["transport"]:
            add("critical", "telnet-enabled",
                "Telnet enabled on VTY lines",
                "Telnet sends usernames, passwords and commands in clear text; "
                "anyone sniffing the LAN owns the device.",
                f"line vty {vty['range']} / transport input {vty['transport']}",
                "Use SSH only: `transport input ssh`, plus `ip ssh version 2`.")
        if not vty["access_class"]:
            add("high", "vty-no-acl",
                "VTY management not restricted by ACL",
                "Any host that can reach the device can attempt to log in to "
                "management lines.",
                f"line vty {vty['range']} (no access-class)",
                "Add `access-class <mgmt-acl> in` permitting only admin hosts.")

    # ACLs
    for name, entries in dev.acls_defined.items():
        for entry in entries:
            low = entry.lower()
            if re.search(r"\bpermit\s+(ip\s+)?any\s+any\b", low) or \
               re.match(r"(?i)^\d*\s*permit\s+any\s*$", entry):
                add("high", "acl-any-any",
                    f"ACL {name} permits any-to-any traffic",
                    "A permit ip any any rule effectively disables filtering "
                    "for everything after it and usually means the ACL "
                    "protects nothing.",
                    entry,
                    "Replace with specific source/destination/port permits and "
                    "keep an explicit deny + logging at the end.")
        if dev.has_config and name not in dev.acls_referenced:
            add("low", "acl-unused",
                f"ACL {name} defined but never applied",
                "An unreferenced ACL filters nothing; it may give a false "
                "sense of security or be leftover config.",
                f"access-list {name} ({len(entries)} entries)",
                "Apply it where intended (access-group/access-class) or remove it.")

    # Interfaces
    for iface in dev.interfaces:
        status = dev.interface_status.get(_norm_iface(iface.name), "")
        if status == "notconnect" and not iface.shutdown:
            add("medium", "unused-port-up",
                f"Unused port {iface.name} is not shutdown",
                "A live, unused wall port lets anyone plug in and join the LAN.",
                f"{iface.name}: show interfaces status = notconnect, no shutdown",
                "Shutdown unused ports and park them in an unused VLAN.")
        if iface.switchport_mode == "access" and not iface.shutdown:
            if not iface.port_security:
                add("medium", "no-port-security",
                    f"Access port {iface.name} has no port-security",
                    "Without port-security, any device/MAC can connect, and "
                    "MAC flooding / rogue devices go unnoticed.",
                    f"interface {iface.name} switchport mode access (no port-security)",
                    "Enable `switchport port-security` with maximum MACs and a "
                    "violation action suited to your environment.")
            if iface.access_vlan in ("", "1"):
                add("low", "access-vlan-default",
                    f"Access port {iface.name} is in default VLAN 1",
                    "VLAN 1 is the default/native VLAN everywhere; user traffic "
                    "there mixes with management/control traffic.",
                    f"interface {iface.name} access vlan {iface.access_vlan or '(default 1)'}",
                    "Put users in a dedicated data VLAN; keep VLAN 1 unused.")
        if iface.switchport_mode == "trunk" and not iface.shutdown:
            allowed = iface.trunk_allowed_vlans.lower()
            if not allowed or allowed == "all" or "add" in allowed and "all" in allowed:
                add("medium", "trunk-all-vlans",
                    f"Trunk {iface.name} allows all VLANs",
                    "A trunk carrying every VLAN extends every broadcast domain "
                    "to that link and enables VLAN-hopping style attacks.",
                    f"interface {iface.name} trunk allowed vlan {iface.trunk_allowed_vlans or '(default: all)'}",
                    "Restrict: `switchport trunk allowed vlan <only-needed>`.")
            if iface.trunk_native_vlan in ("", "1"):
                add("low", "native-vlan-default",
                    f"Trunk {iface.name} uses default native VLAN 1",
                    "Native VLAN 1 on trunks is a known VLAN-hopping ingredient "
                    "and mixes untagged user/control traffic.",
                    f"interface {iface.name} native vlan {iface.trunk_native_vlan or '(default 1)'}",
                    "Set a dedicated unused native VLAN and tag it if supported.")

    if dev.vlans and "1" in dev.vlans and len(dev.vlans) > 1:
        add("info", "vlan1-present",
            "VLAN 1 present alongside other VLANs",
            "Normal on Cisco, but VLAN 1 should carry no user/management "
            "traffic in a hardened design.",
            f"VLANs seen: {', '.join(sorted(dev.vlans, key=int))}",
            "Keep VLAN 1 empty; move management to a dedicated VLAN.")

    if dev.default_gateway or dev.default_route:
        add("info", "default-route",
            "Default gateway/route present",
            "Informational: confirms how the device reaches other networks.",
            f"default gateway/route: {dev.default_gateway or dev.default_route}",
            "Verify this points at your intended router/firewall.")

    f.sort(key=lambda x: -SEVERITY_ORDER[x.severity])
    return f


def summarise(dev, findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for x in findings:
        counts[x.severity] += 1
    max_sev = max((x.severity for x in findings),
                  key=lambda s: SEVERITY_ORDER[s], default="info")
    return {
        "vendor": dev.vendor,
        "hostname": dev.hostname or "(unknown)",
        "interfaces_parsed": len(dev.interfaces),
        "vlans_parsed": sorted(dev.vlans, key=lambda v: int(v)) if dev.vlans else [],
        "acls_defined": sorted(dev.acls_defined),
        "stats": {"interfaces_parsed": len(dev.interfaces), "vlans_parsed": sorted(dev.vlans, key=lambda v: int(v)) if dev.vlans else [], "acls_defined": sorted(dev.acls_defined)},
        "counts": counts,
        "max_severity": max_sev if findings else "none",
        "findings": [asdict(x) for x in findings],
    }


def render_text(report):
    out = []
    out.append("=" * 68)
    out.append("Firewall & Switch Config Analyzer — read-only report")
    out.append("=" * 68)
    out.append(f"Vendor module : {report['vendor']}")
    out.append(f"Hostname      : {report['hostname']}")
    if report.get("stats"):
        for k, v in report["stats"].items():
            label = k.replace("_", " ").title()
            val = ", ".join(str(x) for x in v) if isinstance(v, list) else str(v)
            out.append(f"{label:<14}: {val or '(none)'}")
    c = report["counts"]
    out.append(f"Findings      : {c['critical']} critical, {c['high']} high, "
               f"{c['medium']} medium, {c['low']} low, {c['info']} info")
    out.append("")
    if not report["findings"]:
        out.append("No findings. (That means no known-bad patterns were seen in")
        out.append("the input provided — not a guarantee the device is secure.)")
    for x in report["findings"]:
        out.append(f"[{x['severity'].upper()}] {x['title']}")
        out.append(f"  Why      : {x['explanation']}")
        out.append(f"  Evidence : {x['evidence']}")
        out.append(f"  Fix      : {x['recommendation']}")
        out.append("")
    out.append("Read-only tool: nothing was connected to or changed. Preview,")
    out.append("approve and apply any fix yourself, with a rollback plan.")
    return "\n".join(out)


# ------------------------------------------------------- vendor detection

def detect_vendor(text):
    """Best-effort format detection; --vendor overrides it."""
    low = text.lower()
    scores = {"fortinet": 0, "windows": 0, "linux": 0, "cisco-ios": 0}
    if "config firewall policy" in low or "config system interface" in low \
            or "fortigate" in low or "set srcintf" in low:
        scores["fortinet"] += 5
    if "rule name:" in low and "direction:" in low and "action:" in low:
        scores["windows"] += 5
    if "windows firewall" in low or "netsh advfirewall" in low:
        scores["windows"] += 3
    if "iptables" in low or "nft list" in low or "table inet" in low \
            or re.search(r"(?m)^\*filter\s*$", text) \
            or re.search(r"(?m)^Chain (INPUT|OUTPUT|FORWARD)\b", text) \
            or re.search(r"(?m)^-A (INPUT|OUTPUT|FORWARD)\b", text):
        scores["linux"] += 5
    if re.search(r"(?im)^\s*hostname\s+\S+", text) and \
            re.search(r"(?im)^interface\s+\S+", text):
        scores["cisco-ios"] += 4
    if "show running-config" in low or "switchport mode" in low \
            or "line vty" in low:
        scores["cisco-ios"] += 3
    best = max(scores, key=lambda k: scores[k])
    return best if scores[best] > 0 else "cisco-ios"


def _finding(findings, sev, check, title, expl, evidence, rec):
    findings.append(Finding(sev, check, title, expl, evidence, rec))


def _sort_findings(findings):
    findings.sort(key=lambda x: -SEVERITY_ORDER[x.severity])
    return findings


def generic_report(vendor, hostname, stats, findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for x in findings:
        counts[x.severity] += 1
    max_sev = max((x.severity for x in findings),
                  key=lambda s: SEVERITY_ORDER[s], default="info")
    return {
        "vendor": vendor,
        "hostname": hostname or "(unknown)",
        "stats": stats,
        "counts": counts,
        "max_severity": max_sev if findings else "none",
        "findings": [asdict(x) for x in findings],
    }


# ------------------------------------------------------------- Fortinet

def _forti_unquote(value):
    return value.strip().strip('"').strip()


def parse_fortinet(text):
    """Parse FortiOS config blocks into {config_path: {edit_name: {set: [vals]}}}.

    Also captures top-level `set` lines under a config block with no edit
    (stored under edit name ''). Partial input is tolerated.
    """
    blocks = {}
    stack = []          # list of (kind, name) kind=config|edit
    current_path = None
    current_edit = None

    for raw in text.splitlines():
        s = raw.strip()
        low = s.lower()
        if not s or s.startswith("#"):
            continue
        if low.startswith("config "):
            path = s[7:].strip()
            stack.append(("config", path))
            current_path = path
            current_edit = None
            blocks.setdefault(path, {})
            continue
        if low.startswith("edit "):
            name = _forti_unquote(s[5:])
            stack.append(("edit", name))
            current_edit = name
            if current_path is not None:
                blocks.setdefault(current_path, {}).setdefault(name, {})
            continue
        if low == "next":
            if stack and stack[-1][0] == "edit":
                stack.pop()
            current_edit = None
            continue
        if low == "end":
            # pop to matching config
            while stack:
                kind, _name = stack.pop()
                if kind == "config":
                    break
            current_path = None
            current_edit = None
            for kind, name in reversed(stack):
                if kind == "config":
                    current_path = name
                    break
            continue
        if low.startswith("set ") and current_path is not None:
            rest = s[4:].strip()
            parts = rest.split(None, 1)
            key = parts[0].lower()
            vals = []
            if len(parts) > 1:
                vals = [_forti_unquote(v) for v in
                        re.findall(r'"[^"]*"|\S+', parts[1])]
            edit_name = current_edit if current_edit is not None else ""
            blocks.setdefault(current_path, {}).setdefault(edit_name, {})[key] = vals
        elif low.startswith("unset ") and current_path is not None:
            key = s[6:].strip().lower()
            edit_name = current_edit if current_edit is not None else ""
            blocks.setdefault(current_path, {}).setdefault(edit_name, {})[key] = []
    return blocks


def _vals(entry, key, default=None):
    return entry.get(key, default if default is not None else [])


def _first(entry, key, default=""):
    vals = entry.get(key, [])
    return vals[0] if vals else default


def analyze_fortinet(text):
    blocks = parse_fortinet(text)
    findings = []
    add = lambda *a: _finding(findings, *a)  # noqa: E731

    hostname = ""
    global_cfg = blocks.get("system global", {}).get("", {})
    hostname = _first(global_cfg, "hostname")
    if not hostname:
        m = re.search(r"(?im)^\s*set hostname\s+\"?([^\s\"]+)", text)
        hostname = m.group(1) if m else ""

    policies = blocks.get("firewall policy", {})
    interfaces = blocks.get("system interface", {})
    admins = blocks.get("system admin", {})
    addresses = blocks.get("firewall address", {})
    services = blocks.get("firewall service custom", {})
    sslvpn = blocks.get("vpn ssl settings", {}).get("", {})

    # --- global admin settings -------------------------------------------
    if _first(global_cfg, "admin-https-redirect", "enable").lower() == "disable":
        add("medium", "fortinet-no-https-redirect",
            "Admin HTTP does not redirect to HTTPS",
            "admin-https-redirect is disabled, so admin logins may happen "
            "over clear-text HTTP.",
            "config system global / set admin-https-redirect disable",
            "Enable `set admin-https-redirect enable` and prefer HTTPS/SSH only.")
    if _first(global_cfg, "admin-telnet", "").lower() == "enable":
        add("critical", "fortinet-telnet-admin",
            "Telnet admin access enabled",
            "Telnet sends admin credentials and commands in clear text.",
            "config system global / set admin-telnet enable",
            "Disable Telnet; manage via SSH/HTTPS restricted to admin hosts.")

    # --- interfaces / management exposure ---------------------------------
    wan_ifaces = set()
    for name, cfg in interfaces.items():
        if not name:
            continue
        role = _first(cfg, "role").lower()
        alias = _first(cfg, "alias").lower()
        if role == "wan" or "wan" in name.lower() or "wan" in alias:
            wan_ifaces.add(name)
        allow = [v.lower() for v in _vals(cfg, "allowaccess")]
        is_wan = name in wan_ifaces
        for proto in allow:
            if proto == "telnet":
                add("critical", "fortinet-telnet-interface",
                    f"Telnet management allowed on interface {name}",
                    "Telnet management is clear text and brute-forceable.",
                    f"interface {name}: set allowaccess {' '.join(allow)}",
                    "Remove telnet from allowaccess; use SSH/HTTPS from admin hosts only.")
            elif proto == "http":
                add("high", "fortinet-http-interface",
                    f"HTTP management allowed on interface {name}",
                    "HTTP admin access exposes credentials in clear text.",
                    f"interface {name}: set allowaccess {' '.join(allow)}",
                    "Remove http from allowaccess; keep https with trusted hosts.")
            elif proto in ("https", "ssh", "snmp") and is_wan:
                add("high", "fortinet-wan-management",
                    f"Management ({proto}) exposed on WAN interface {name}",
                    "Firewall management reachable from the internet is a "
                    "top attack target (credential stuffing, CVE exploitation).",
                    f"interface {name} (WAN): set allowaccess {' '.join(allow)}",
                    "Remove management from WAN allowaccess, or restrict with "
                    "trusted hosts / local-in policy and MFA.")
        if _first(cfg, "status", "up").lower() == "down":
            add("info", "fortinet-interface-down",
                f"Interface {name} is administratively down",
                "Informational: confirm this interface is intentionally unused.",
                f"interface {name}: set status down",
                "Keep unused interfaces down and without allowaccess.")

    # --- admins ------------------------------------------------------------
    for name, cfg in admins.items():
        if not name:
            continue
        if name.lower() == "admin":
            add("medium", "fortinet-default-admin",
                "Default 'admin' account still present",
                "The built-in admin name is known to every attacker; it "
                "attracts constant brute-force attempts.",
                "config system admin / edit \"admin\"",
                "Create named admin accounts, then disable/rename the default "
                "where your FortiOS version allows, with a strong password + MFA.")
        if _first(cfg, "two-factor", "disable").lower() in ("disable", ""):
            add("info", "fortinet-admin-no-mfa",
                f"Admin {name} has no two-factor authentication in config",
                "No two-factor setting was seen for this admin. MFA strongly "
                "reduces the impact of a stolen admin password.",
                f"edit \"{name}\" (no set two-factor)",
                "Enable FortiToken/email two-factor for all admins.")
        trusthosts = [v for k, v in cfg.items() if k.startswith("trusthost")]
        if not trusthosts:
            add("medium", "fortinet-admin-no-trusthost",
                f"Admin {name} has no trusted-host restriction",
                "This admin can log in from any source address that can reach "
                "a management interface.",
                f"edit \"{name}\" (no set trusthost)",
                "Restrict admins with trusthost entries for your admin network.")

    # --- policies ----------------------------------------------------------
    for pid, cfg in policies.items():
        if not pid:
            continue
        name = _first(cfg, "name", f"policy {pid}")
        status = _first(cfg, "status", "enable").lower()
        action = _first(cfg, "action", "deny").lower()
        srcaddr = [v.lower() for v in _vals(cfg, "srcaddr")]
        dstaddr = [v.lower() for v in _vals(cfg, "dstaddr")]
        service = [v.upper() for v in _vals(cfg, "service")]
        srcintf = _vals(cfg, "srcintf")
        dstintf = _vals(cfg, "dstintf")
        logtraffic = _first(cfg, "logtraffic", "").lower()
        label = f"policy {pid} ({name})"

        if status == "disable":
            add("low", "fortinet-policy-disabled",
                f"Disabled policy left in place: {label}",
                "Disabled policies add confusion and can be re-enabled by "
                "mistake with outdated rules.",
                f"{label}: set status disable",
                "Delete disabled policies you no longer need, or document why kept.")
            continue
        if action != "accept":
            continue
        any_src = any(a in ("all", "any") for a in srcaddr)
        any_dst = any(a in ("all", "any") for a in dstaddr)
        all_service = any(s == "ALL" for s in service)
        if any_src and any_dst and all_service:
            add("critical", "fortinet-policy-any-any",
                f"Any-any accept policy: {label}",
                "Source all, destination all, service ALL means this policy "
                "accepts everything — filtering effectively does not exist here.",
                f"{label}: srcaddr={srcaddr} dstaddr={dstaddr} service={service}",
                "Scope the policy to real sources, destinations and services; "
                "keep an explicit deny + logging policy at the end.")
        elif all_service:
            add("high", "fortinet-policy-service-all",
                f"Policy allows ALL services: {label}",
                "Service ALL opens every port/protocol between the matched "
                "source and destination, far beyond least privilege.",
                f"{label}: service=ALL src={srcaddr} dst={dstaddr}",
                "Replace ALL with the specific services actually needed.")
        elif any_src and any_dst:
            add("high", "fortinet-policy-any-any-address",
                f"Policy accepts any source to any destination: {label}",
                "Address objects are all/any on both sides; only the service "
                "list limits this rule.",
                f"{label}: srcaddr={srcaddr} dstaddr={dstaddr} service={service}",
                "Restrict source/destination address objects to real networks/hosts.")
        if logtraffic in ("disable", ""):
            add("medium", "fortinet-policy-no-logging",
                f"Accept policy without traffic logging: {label}",
                "Without logtraffic you cannot audit who used this rule or "
                "investigate incidents through it.",
                f"{label}: logtraffic {logtraffic or '(not set)'}",
                "Set `set logtraffic all` (or utm) on accept policies.")
        if any(i in wan_ifaces for i in srcintf) and any_dst:
            add("high", "fortinet-policy-wan-to-any",
                f"WAN-initiated policy to any destination: {label}",
                "Traffic initiated from the WAN side toward any internal "
                "destination is exactly what a perimeter firewall should deny "
                "by default.",
                f"{label}: srcintf={srcintf} dstintf={dstintf} dstaddr={dstaddr}",
                "Publish only specific servers/services via VIP + scoped policy.")
        if _first(cfg, "nat", "disable").lower() == "enable" and any_src and any_dst:
            add("info", "fortinet-policy-nat-any",
                f"NAT enabled on broad policy: {label}",
                "Informational: NAT on an any-any policy hides internal "
                "sources and complicates auditing.",
                f"{label}: set nat enable",
                "Confirm NAT is intended and scope the policy.")

    # --- SSL VPN -----------------------------------------------------------
    if sslvpn:
        srcaddr = [v.lower() for v in _vals(sslvpn, "source-address")]
        srcintf = _vals(sslvpn, "source-interface")
        if any(a in ("all", "any") for a in srcaddr):
            add("high", "fortinet-sslvpn-broad-source",
                "SSL VPN accepts connections from any source address",
                "SSL VPN portals are heavily scanned and exploited; an "
                "unrestricted source address maximises exposure.",
                f"config vpn ssl settings: source-address={srcaddr} "
                f"source-interface={srcintf}",
                "Restrict source-address to known ranges where possible, "
                "enforce MFA, keep FortiOS patched, consider IPsec/ZTNA.")
        else:
            add("info", "fortinet-sslvpn-present",
                "SSL VPN configured",
                "Informational: keep FortiOS patched and MFA enforced; SSL "
                "VPN is a frequent CVE target.",
                f"source-interface={srcintf} source-address={srcaddr}",
                "Patch promptly; restrict sources; enforce MFA.")

    stats = {
        "policies_parsed": len([p for p in policies if p]),
        "interfaces_parsed": len([i for i in interfaces if i]),
        "admins_parsed": len([a for a in admins if a]),
        "address_objects": len([a for a in addresses if a]),
        "custom_services": len([s for s in services if s]),
    }
    return hostname, stats, _sort_findings(findings)


# -------------------------------------------------------------- Windows

def parse_windows_rules(text):
    rules = []
    current = {}
    profile_states = {}

    def flush():
        if current.get("rule name"):
            rules.append(dict(current))

    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            flush()
            current.clear()
            continue
        m = re.match(r"^([^:]{2,40}):\s*(.*)$", s)
        if m:
            key = m.group(1).strip().lower()
            val = m.group(2).strip()
            if key == "rule name" and current.get("rule name"):
                flush()
                current.clear()
            current[key] = val
            if key in ("state",) and val.upper() in ("ON", "OFF"):
                profile_states.setdefault("last", val.upper())
            continue
        m = re.search(r"(?i)(domain|private|public)\s+profile.*?state\s+(on|off)", s)
        if m:
            profile_states[m.group(1).lower()] = m.group(2).upper()
    flush()
    return rules, profile_states


def analyze_windows(text):
    rules, profile_states = parse_windows_rules(text)
    findings = []
    add = lambda *a: _finding(findings, *a)  # noqa: E731

    for profile, state in profile_states.items():
        if state == "OFF":
            add("critical", "windows-firewall-profile-off",
                f"Windows Firewall profile is OFF ({profile})",
                "A disabled firewall profile leaves every listening service "
                "on this machine reachable.",
                f"{profile} profile state OFF",
                "Enable the profile: netsh advfirewall set allprofiles state on")

    sensitive = {"3389": "RDP", "445": "SMB", "23": "Telnet",
                 "135": "RPC", "139": "NetBIOS", "5985": "WinRM",
                 "5986": "WinRM-HTTPS"}
    for rule in rules:
        name = rule.get("rule name", "(unnamed)")
        enabled = rule.get("enabled", "").lower()
        direction = rule.get("direction", "").lower()
        action = rule.get("action", "").lower()
        remote_ip = rule.get("remoteip", rule.get("remote ip", "")).lower()
        local_port = rule.get("localport", rule.get("local port", "")).lower()
        protocol = rule.get("protocol", "").lower()
        program = rule.get("program", "").lower()
        profiles = rule.get("profiles", "").lower()
        if enabled in ("no", "false"):
            continue
        if direction != "in" or action != "allow":
            continue
        any_remote = remote_ip in ("any", "*", "")
        any_port = local_port in ("any", "*", "")
        any_program = program in ("any", "*", "")
        ev = (f"Rule '{name}': In Allow, RemoteIP={remote_ip or 'Any'}, "
              f"LocalPort={local_port or 'Any'}, Program={program or 'Any'}")
        if any_remote and any_port and any_program:
            add("critical", "windows-inbound-any-any",
                f"Inbound allow-any rule: {name}",
                "This rule allows inbound traffic from anywhere, to any port, "
                "for any program — the firewall is effectively open.",
                ev,
                "Delete or scope the rule to a specific program, port and "
                "remote address range.")
        elif any_remote and any_port:
            add("high", "windows-inbound-any-port",
                f"Inbound rule allows any port from anywhere: {name}",
                "Any remote host can reach any local port under this rule.",
                ev,
                "Restrict LocalPort and RemoteIP to what is actually needed.")
        elif any_remote and any_program and not any_port:
            add("medium", "windows-inbound-no-program",
                f"Inbound rule has no program restriction: {name}",
                "Any program listening on the allowed port is exposed to any "
                "remote host, including future/malicious software.",
                ev,
                "Bind the rule to the intended Program path and scope RemoteIP.")
        # sensitive ports open to any
        ports = [p.strip() for p in re.split(r"[,\s]+", local_port) if p.strip()]
        for port in ports:
            if port in sensitive and any_remote:
                sev = "critical" if port in ("3389", "445", "23") else "high"
                add(sev, "windows-sensitive-port-open",
                    f"{sensitive[port]} (port {port}) open inbound to any: {name}",
                    f"{sensitive[port]} exposed to any remote address is a "
                    "classic ransomware/brute-force entry point.",
                    ev,
                    f"Restrict RemoteIP to admin/VPN hosts, or disable the "
                    f"{sensitive[port]} inbound rule.")
        if "public" in profiles and any_remote and (any_port or ports):
            add("medium", "windows-public-profile-rule",
                f"Inbound allow rule applies to Public profile: {name}",
                "Rules active on the Public profile expose the machine on "
                "untrusted networks (cafés, hotels).",
                ev + f", Profiles={profiles}",
                "Limit the rule to Domain/Private profiles unless truly needed.")

    stats = {"rules_parsed": len(rules),
             "inbound_allow_rules": sum(
                 1 for r in rules
                 if r.get("direction", "").lower() == "in"
                 and r.get("action", "").lower() == "allow"
                 and r.get("enabled", "").lower() not in ("no", "false"))}
    return "", stats, _sort_findings(findings)


# ---------------------------------------------------------------- Linux

def analyze_linux(text):
    findings = []
    add = lambda *a: _finding(findings, *a)  # noqa: E731
    policies = {}          # chain -> policy
    rules = []             # (chain, raw_line)
    nft_chains = {}        # chain -> policy
    has_final_drop = {"INPUT": False}
    format_seen = []

    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^:(\w+)\s+(ACCEPT|DROP|REJECT)\b", s)
        if m:
            policies[m.group(1).upper()] = m.group(2).upper()
            format_seen.append("iptables-save")
            continue
        m = re.match(r"^Chain\s+(\w+)\s+\(policy\s+(ACCEPT|DROP|REJECT)\)", s)
        if m:
            policies[m.group(1).upper()] = m.group(2).upper()
            format_seen.append("iptables -L")
            continue
        m = re.match(r"^-A\s+(\w+)\s+(.*)$", s)
        if m:
            rules.append((m.group(1).upper(), s))
            format_seen.append("iptables-save")
            continue
        m = re.match(r"^chain\s+(\w+)\s*\{", s)
        if m:
            nft_chains.setdefault(m.group(1).lower(), "")
            format_seen.append("nftables")
            current_nft = m.group(1).lower()
            analyze_linux._nft = current_nft
            continue
        m = re.search(r"hook\s+(input|output|forward).*?policy\s+(accept|drop)", s)
        if m:
            nft_chains[m.group(1)] = m.group(2)
            continue
        if re.search(r"\b(tcp|udp)\s+dport\s+", s) or re.search(r"\baccept\b", s):
            chain = getattr(analyze_linux, "_nft", "")
            if chain:
                rules.append((chain.upper(), s))
        # iptables -L rows: target prot opt source destination ...
        m = re.match(r"^(ACCEPT|DROP|REJECT)\s+(tcp|udp|all|icmp)\b.*", s)
        if m and "Chain" not in s:
            rules.append(("INPUT", s))

    for chain, policy in list(policies.items()):
        if chain == "INPUT" and policy == "ACCEPT":
            add("high", "linux-input-policy-accept",
                "INPUT chain default policy is ACCEPT",
                "Anything not explicitly dropped is allowed in — new services "
                "are exposed by default.",
                ":INPUT ACCEPT / Chain INPUT (policy ACCEPT)",
                "Set default INPUT policy to DROP and explicitly allow needed ports.")
        if chain == "FORWARD" and policy == "ACCEPT":
            add("medium", "linux-forward-policy-accept",
                "FORWARD chain default policy is ACCEPT",
                "Forwarded traffic is allowed by default; on a router/gateway "
                "this can expose internal networks.",
                ":FORWARD ACCEPT / Chain FORWARD (policy ACCEPT)",
                "Set FORWARD policy to DROP and allow only intended flows.")
    for chain, policy in nft_chains.items():
        if chain == "input" and policy == "accept":
            add("high", "linux-input-policy-accept",
                "nftables input chain policy is accept",
                "Anything not explicitly dropped is allowed in — new services "
                "are exposed by default.",
                "chain input { policy accept; }",
                "Set input chain policy to drop and explicitly allow needed ports.")

    for chain, line in rules:
        low = line.lower()
        is_accept = bool(re.search(r"-j\s+accept\b", low)) or \
            low.startswith("accept") or bool(re.search(r"\baccept\s*$", low)) or \
            " accept" in low
        if chain == "INPUT" and re.search(r"-j\s+(drop|reject)\b", low):
            has_final_drop["INPUT"] = True
        if not is_accept or chain not in ("INPUT",):
            continue
        src_any = ("0.0.0.0/0" in line or "anywhere" in low
                   or not (re.search(r"-s\s+\S+", line)
                           or re.search(r"\bsaddr\s+\S+", low)))
        dport_m = re.search(r"--dport\s+(\d+(?::\d+)?)", line) or \
            re.search(r"dport\s+(\d+(?::\d+)?)", line) or \
            re.search(r"dpt:(\d+)", line)
        dport = dport_m.group(1) if dport_m else ""
        if src_any and not dport and ("-p tcp" not in low and "-p udp" not in low
                                      or "--dport" not in low):
            # broad accept with no port restriction (allow established etc. excluded)
            if "established" not in low and "related" not in low \
                    and "-i lo" not in low and "iif lo" not in low \
                    and "icmp" not in low:
                add("critical", "linux-any-any-accept",
                    "INPUT accepts traffic from anywhere with no port limit",
                    "An unrestricted ACCEPT rule in INPUT disables filtering "
                    "for everything after it.",
                    line,
                    "Remove/scope the rule: specific source, protocol and port.")
                continue
        if dport == "22" and src_any:
            add("high", "linux-ssh-open-world",
                "SSH (port 22) open to the world",
                "World-open SSH receives constant brute-force and exploit "
                "attempts.",
                line,
                "Restrict SSH source addresses, use key-only auth, consider "
                "fail2ban / non-standard access via VPN.")
        if dport in ("23", "445", "3389") and src_any:
            svc = {"23": "Telnet", "445": "SMB", "3389": "RDP"}[dport]
            add("critical", "linux-sensitive-port-open",
                f"{svc} (port {dport}) open to the world",
                f"{svc} exposed to any source is a classic compromise path.",
                line,
                f"Block {svc} from untrusted sources entirely.")
        if dport and ":" in dport and src_any:
            lo_p, hi_p = dport.split(":", 1)
            try:
                if int(hi_p) - int(lo_p) >= 1000:
                    add("medium", "linux-broad-port-range",
                        f"Very broad port range open to anywhere: {dport}",
                        "Thousands of open ports multiply the attack surface "
                        "far beyond a single service.",
                        line,
                        "Narrow the range to the ports the service truly needs.")
            except ValueError:
                pass

    if policies.get("INPUT") == "ACCEPT" and not has_final_drop["INPUT"]:
        add("medium", "linux-no-final-drop",
            "No final DROP/REJECT rule in INPUT",
            "With policy ACCEPT and no closing drop rule, unmatched inbound "
            "traffic is allowed.",
            "INPUT policy ACCEPT, no -j DROP/REJECT rule seen",
            "Add a final DROP (with logging if desired) or set policy DROP.")

    stats = {"format_detected": sorted(set(format_seen)) or ["unknown"],
             "chain_policies": policies or nft_chains,
             "rules_parsed": len(rules)}
    return "", stats, _sort_findings(findings)


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Read-only firewall & switch config analyzer "
                    "(v2: Cisco, Fortinet, Windows, Linux). Never applies changes.")
    p.add_argument("files", nargs="+",
                   help="text file(s) with config / show output; '-' for stdin")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--vendor", default="auto",
                   choices=["auto", "cisco", "cisco-ios", "fortinet",
                            "windows", "linux"],
                   help="vendor module (default: auto-detect format)")
    args = p.parse_args(argv)

    chunks = []
    for path in args.files:
        try:
            if path == "-":
                chunks.append(sys.stdin.read())
            else:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    chunks.append(fh.read())
        except OSError as exc:
            print(f"error: cannot read {path}: {exc}", file=sys.stderr)
            return 4

    text = "\n".join(chunks)
    vendor = detect_vendor(text) if args.vendor == "auto" else args.vendor
    if vendor in ("cisco", "cisco-ios"):
        dev = parse_cisco_ios(text)
        findings = analyze(dev)
        report = summarise(dev, findings)
    elif vendor == "fortinet":
        hostname, stats, findings = analyze_fortinet(text)
        report = generic_report("fortinet", hostname, stats, findings)
    elif vendor == "windows":
        hostname, stats, findings = analyze_windows(text)
        report = generic_report("windows", hostname, stats, findings)
    else:
        hostname, stats, findings = analyze_linux(text)
        report = generic_report("linux", hostname, stats, findings)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))

    if not findings:
        return 0
    return EXIT_BY_SEVERITY[report["max_severity"]]


if __name__ == "__main__":
    sys.exit(main())
