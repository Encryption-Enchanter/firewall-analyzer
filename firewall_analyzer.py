#!/usr/bin/env python3
"""
Firewall & Switch Config Analyzer — CUTZOO edition.

Read-only analysis of network device configurations and `show` outputs.
It explains rules in plain language and flags risky settings.

SAFETY PROMISE: this tool NEVER connects to a device and NEVER applies
changes. It only reads text files you give it. Any fix is a recommendation
for you to preview, approve, and apply yourself, with a rollback plan.

v1: Cisco IOS module. Roadmap: Fortinet FortiGate next, then Windows/Linux
firewalls. The parser/finding architecture is vendor-neutral so new modules
plug in beside the Cisco one.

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
    out.append(f"Interfaces    : {report['interfaces_parsed']} parsed")
    out.append(f"VLANs         : {', '.join(report['vlans_parsed']) or '(none seen)'}")
    out.append(f"ACLs defined  : {', '.join(report['acls_defined']) or '(none)'}")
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


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Read-only firewall & switch config analyzer "
                    "(v1: Cisco IOS). Never applies changes.")
    p.add_argument("files", nargs="+",
                   help="text file(s) with config / show output; '-' for stdin")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--vendor", default="cisco-ios", choices=["cisco-ios"],
                   help="vendor module (fortinet and windows/linux on the roadmap)")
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

    dev = parse_cisco_ios("\n".join(chunks))
    findings = analyze(dev)
    report = summarise(dev, findings)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))

    if not findings:
        return 0
    return EXIT_BY_SEVERITY[report["max_severity"]]


if __name__ == "__main__":
    sys.exit(main())
