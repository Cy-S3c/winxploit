"""
winxploit.modules.recon.network - Network Configuration Enumeration
===================================================================

Comprehensive enumeration of network interfaces, routing tables, ARP cache,
active connections, firewall rules, and proxy settings on a Windows target.
Identifies dual-homed hosts and interesting listeners for lateral movement.

MITRE ATT&CK: T1016 (System Network Configuration Discovery),
               T1049 (System Network Connections Discovery)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from winxploit.core.module_base import (
    BaseModule,
    OpsecRating,
    OptionType,
    Reliability,
    RequiredAccess,
)
from winxploit.core.module_result import CheckResult, ModuleResult
from winxploit.utils.locale import sanitize_command_arg

# Well-known ports of interest for pivoting / lateral movement
_INTERESTING_PORTS: dict[int, str] = {
    22: "SSH",
    80: "HTTP",
    135: "RPC/WMI",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1434: "MSSQL-Browser",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


class NetworkEnumeration(BaseModule):
    """Enumerate network configuration, connections, and firewall rules.

    Collects interface details, routing table, ARP cache, active listening
    and established connections, Windows Firewall rules, and proxy settings.
    Automatically detects dual-homed hosts and flags interesting listeners.

    All commands are read-only and produce minimal forensic footprint.
    """

    name = "recon/network"
    description = "Enumerate network configuration, connections, and firewall rules"
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1016/",
        "https://attack.mitre.org/techniques/T1049/",
    ]
    mitre_attack = ["T1016", "T1049"]
    target_os = ["Windows 10", "Windows 11", "Windows Server 2016",
                 "Windows Server 2019", "Windows Server 2022"]
    required_privileges = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation events for ipconfig.exe, route.exe, arp.exe, netstat.exe, netsh.exe"]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # ------------------------------------------------------------------
    # Options
    # ------------------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options for this module."""
        self.register_option(
            name="ENUM_FIREWALL_RULES",
            description="Enumerate all firewall rules (can produce large output)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="MAX_FIREWALL_RULES",
            description="Maximum number of firewall rules to collect (0=unlimited)",
            option_type=OptionType.INTEGER,
            required=False,
            default=200,
        )
        self.register_option(
            name="ENUM_ARP",
            description="Enumerate ARP cache",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # ------------------------------------------------------------------
    # check()
    # ------------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Verify that network enumeration commands are available."""
        try:
            result = await session.execute("ipconfig /all")
            if result.return_code == 0 and result.stdout.strip():
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details="Network enumeration commands are accessible.",
                )
            return CheckResult.not_vulnerable(
                details="ipconfig returned unexpected results.",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(
                details=f"Command execution failed: {exc}",
            )

    # ------------------------------------------------------------------
    # run()
    # ------------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Execute network configuration enumeration."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  NETWORK CONFIGURATION ENUMERATION")
        output_lines.append("=" * 70)

        try:
            # --- Interfaces ---
            interfaces = await self._enum_interfaces(session)
            structured["interfaces"] = interfaces
            output_lines.append("")
            output_lines.extend(self._format_interfaces(interfaces))

            # --- Routes ---
            routes = await self._enum_routes(session)
            structured["routes"] = routes
            output_lines.append("")
            output_lines.extend(self._format_routes(routes))

            # --- ARP Cache ---
            if self.get_option("ENUM_ARP"):
                arp_cache = await self._enum_arp(session)
                structured["arp_cache"] = arp_cache
                output_lines.append("")
                output_lines.extend(self._format_arp(arp_cache))

            # --- Netstat (listening + established) ---
            listening, established = await self._enum_connections(session)
            structured["listening_ports"] = listening
            structured["established_connections"] = established
            output_lines.append("")
            output_lines.extend(self._format_connections(listening, established))

            # --- Firewall Rules ---
            if self.get_option("ENUM_FIREWALL_RULES"):
                fw_rules = await self._enum_firewall_rules(session)
                structured["firewall_rules"] = fw_rules
                output_lines.append("")
                output_lines.extend(self._format_firewall_rules(fw_rules))

            # --- Proxy Settings ---
            proxy = await self._enum_proxy(session)
            structured["proxy_settings"] = proxy
            output_lines.append("")
            output_lines.extend(self._format_proxy(proxy))

            # --- Dual-homed analysis ---
            dual_homed = self._detect_dual_homed(interfaces)
            structured["dual_homed"] = dual_homed
            if dual_homed["is_dual_homed"]:
                output_lines.append("")
                output_lines.extend(self._format_dual_homed(dual_homed))

            # --- Interesting listeners ---
            interesting = self._find_interesting_listeners(listening)
            structured["interesting_listeners"] = interesting
            if interesting:
                output_lines.append("")
                output_lines.extend(self._format_interesting(interesting))

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Network enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        output_lines.append("")
        output_lines.append("=" * 70)
        output_lines.append("  ENUMERATION COMPLETE")
        output_lines.append("=" * 70)

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1016", "T1049"],
            start_time=start_time,
            end_time=end_time,
        )

    # ==================================================================
    # Enumeration helpers
    # ==================================================================

    async def _enum_interfaces(self, session: Any) -> list[dict[str, Any]]:
        """Parse ``ipconfig /all`` into a list of interface dictionaries."""
        result = await session.execute("ipconfig /all")
        if result.return_code != 0 or not result.stdout.strip():
            return []

        interfaces: list[dict[str, Any]] = []
        current: dict[str, Any] = {}

        for raw_line in result.stdout.splitlines():
            line = raw_line.rstrip()

            # Adapter header: no leading whitespace, ends with ':'
            if line and not line.startswith(" ") and line.endswith(":"):
                if current:
                    interfaces.append(current)
                current = {"name": line.rstrip(":").strip(), "ipv4_addresses": [], "ipv6_addresses": []}
                continue

            if not current:
                continue

            # Key-value lines inside an adapter block
            stripped = line.strip()
            if not stripped:
                continue

            # Continuation lines (start with lots of spaces but no dot-leader)
            kv_match = re.match(r"^\s+([\w\s\-\(\)]+?)\s*[\.\s]*:\s*(.*)", line)
            if kv_match:
                key = kv_match.group(1).strip()
                value = kv_match.group(2).strip()
                key_lower = key.lower()

                if "description" in key_lower:
                    current["description"] = value
                elif "physical address" in key_lower:
                    current["mac_address"] = value
                elif "dhcp enabled" in key_lower:
                    current["dhcp_enabled"] = value.lower() == "yes"
                elif key_lower == "ipv4 address" or key_lower.startswith("ipv4"):
                    # Remove "(Preferred)" suffix
                    addr = re.sub(r"\(.*\)", "", value).strip()
                    if addr:
                        current["ipv4_addresses"].append(addr)
                elif key_lower.startswith("ipv6") or "link-local ipv6" in key_lower:
                    addr = re.sub(r"\(.*\)", "", value).strip()
                    addr = addr.split("%")[0]  # Remove zone ID
                    if addr:
                        current["ipv6_addresses"].append(addr)
                elif "subnet mask" in key_lower:
                    current["subnet_mask"] = value
                elif "default gateway" in key_lower:
                    if value:
                        current.setdefault("gateways", []).append(value)
                elif "dns server" in key_lower:
                    if value:
                        current.setdefault("dns_servers", []).append(value)
                elif "dhcp server" in key_lower:
                    current["dhcp_server"] = value
                elif "connection-specific dns suffix" in key_lower:
                    current["dns_suffix"] = value
                elif "media state" in key_lower:
                    current["media_state"] = value

        if current:
            interfaces.append(current)

        return interfaces

    async def _enum_routes(self, session: Any) -> list[dict[str, Any]]:
        """Parse ``route print`` into a list of route entries."""
        result = await session.execute("route print")
        if result.return_code != 0 or not result.stdout.strip():
            return []

        routes: list[dict[str, Any]] = []
        in_ipv4_table = False

        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()

            if "ipv4 route table" in line.lower() or "active routes:" in line.lower():
                in_ipv4_table = True
                continue

            if "persistent routes:" in line.lower() or "ipv6 route table" in line.lower():
                in_ipv4_table = False
                continue

            if not in_ipv4_table or not line:
                continue

            # Skip header lines
            if line.lower().startswith("network") or line.startswith("="):
                continue

            # Parse: Network Destination  Netmask  Gateway  Interface  Metric
            parts = line.split()
            if len(parts) >= 5:
                try:
                    route: dict[str, Any] = {
                        "destination": parts[0],
                        "netmask": parts[1],
                        "gateway": parts[2],
                        "interface": parts[3],
                        "metric": int(parts[4]) if parts[4].isdigit() else parts[4],
                    }
                    routes.append(route)
                except (ValueError, IndexError):
                    continue

        return routes

    async def _enum_arp(self, session: Any) -> list[dict[str, Any]]:
        """Parse ``arp -a`` into a list of ARP entries."""
        result = await session.execute("arp -a")
        if result.return_code != 0 or not result.stdout.strip():
            return []

        entries: list[dict[str, Any]] = []
        current_interface = ""

        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            # Interface header
            iface_match = re.match(r"Interface:\s*([\d.]+)\s*---\s*0x([0-9a-fA-F]+)", line)
            if iface_match:
                current_interface = iface_match.group(1)
                continue

            # Skip header row
            if line.lower().startswith("internet") or line.lower().startswith("---"):
                continue

            # ARP entry: IP  MAC  Type
            parts = line.split()
            if len(parts) >= 3:
                entry: dict[str, Any] = {
                    "ip": parts[0],
                    "mac": parts[1],
                    "type": parts[2],
                }
                if current_interface:
                    entry["interface"] = current_interface
                entries.append(entry)

        return entries

    async def _enum_connections(
        self, session: Any
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Parse ``netstat -ano`` into listening and established connections."""
        result = await session.execute("netstat -ano")
        if result.return_code != 0 or not result.stdout.strip():
            return [], []

        listening: list[dict[str, Any]] = []
        established: list[dict[str, Any]] = []

        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            parts = line.split()
            if len(parts) < 4:
                continue

            proto = parts[0].upper()
            if proto not in ("TCP", "UDP"):
                continue

            local_addr = parts[1]
            state = ""
            pid = ""

            if proto == "TCP" and len(parts) >= 5:
                remote_addr = parts[2]
                state = parts[3]
                pid = parts[4]
            elif proto == "UDP" and len(parts) >= 4:
                remote_addr = parts[2] if len(parts) > 3 and not parts[2].isdigit() else "*:*"
                state = "LISTENING" if parts[2] == "*:*" or len(parts) == 4 else ""
                pid = parts[-1]
            else:
                continue

            # Parse address:port
            local_ip, local_port = self._split_address(local_addr)
            remote_ip, remote_port = self._split_address(remote_addr)

            entry: dict[str, Any] = {
                "protocol": proto,
                "local_address": local_ip,
                "local_port": local_port,
                "remote_address": remote_ip,
                "remote_port": remote_port,
                "state": state,
                "pid": int(pid) if pid.isdigit() else 0,
            }

            if state.upper() == "LISTENING" or (proto == "UDP"):
                listening.append(entry)
            elif state.upper() == "ESTABLISHED":
                established.append(entry)

        return listening, established

    async def _enum_firewall_rules(self, session: Any) -> list[dict[str, Any]]:
        """Parse ``netsh advfirewall firewall show rule name=all`` into structured rules."""
        result = await session.execute("netsh advfirewall firewall show rule name=all")
        if result.return_code != 0 or not result.stdout.strip():
            return []

        rules: list[dict[str, Any]] = []
        current_rule: dict[str, Any] = {}
        max_rules = self.get_option("MAX_FIREWALL_RULES") or 0

        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()

            if not line or line.startswith("---"):
                if current_rule:
                    rules.append(current_rule)
                    current_rule = {}
                    if max_rules and len(rules) >= max_rules:
                        break
                continue

            # Key: Value pairs
            if ":" in line:
                key, _, value = line.partition(":")
                key = key.strip().lower()
                value = value.strip()

                if "rule name" in key:
                    if current_rule:
                        rules.append(current_rule)
                        if max_rules and len(rules) >= max_rules:
                            break
                    current_rule = {"name": value}
                elif "enabled" in key:
                    current_rule["enabled"] = value.lower() == "yes"
                elif "direction" in key:
                    current_rule["direction"] = value
                elif "profiles" in key:
                    current_rule["profiles"] = value
                elif "action" in key:
                    current_rule["action"] = value
                elif "localip" in key or "local ip" in key:
                    current_rule["local_ip"] = value
                elif "remoteip" in key or "remote ip" in key:
                    current_rule["remote_ip"] = value
                elif "localport" in key or "local port" in key:
                    current_rule["local_port"] = value
                elif "remoteport" in key or "remote port" in key:
                    current_rule["remote_port"] = value
                elif "protocol" in key:
                    current_rule["protocol"] = value
                elif "program" in key:
                    current_rule["program"] = value

        # Push the last rule
        if current_rule:
            rules.append(current_rule)

        return rules

    async def _enum_proxy(self, session: Any) -> dict[str, Any]:
        """Parse ``netsh winhttp show proxy`` for system proxy settings."""
        data: dict[str, Any] = {
            "configured": False,
            "proxy_server": None,
            "bypass_list": None,
        }

        result = await session.execute("netsh winhttp show proxy")
        if result.return_code != 0 or not result.stdout.strip():
            return data

        output = result.stdout
        if "direct access" in output.lower():
            data["configured"] = False
            return data

        for raw_line in output.splitlines():
            line = raw_line.strip()
            if "proxy server" in line.lower():
                _, _, value = line.partition(":")
                value = value.strip()
                if value:
                    data["configured"] = True
                    data["proxy_server"] = value
            elif "bypass list" in line.lower():
                _, _, value = line.partition(":")
                value = value.strip()
                if value:
                    data["bypass_list"] = value

        return data

    # ==================================================================
    # Analysis helpers
    # ==================================================================

    @staticmethod
    def _detect_dual_homed(interfaces: list[dict[str, Any]]) -> dict[str, Any]:
        """Detect dual-homed hosts by finding multiple NICs in different subnets."""
        result: dict[str, Any] = {
            "is_dual_homed": False,
            "networks": [],
        }

        active_subnets: list[dict[str, str]] = []
        for iface in interfaces:
            # Skip loopback / tunnel / disconnected adapters
            name_lower = iface.get("name", "").lower()
            if "loopback" in name_lower or "tunnel" in name_lower:
                continue
            if iface.get("media_state", "").lower() == "media disconnected":
                continue

            for addr in iface.get("ipv4_addresses", []):
                if addr.startswith("127."):
                    continue
                mask = iface.get("subnet_mask", "255.255.255.0")
                # Compute network address (simple /8, /16, /24 check)
                network = _compute_network(addr, mask)
                if network:
                    active_subnets.append({
                        "interface": iface.get("name", "Unknown"),
                        "ip": addr,
                        "mask": mask,
                        "network": network,
                    })

        # Deduplicate by network
        unique_networks = {s["network"] for s in active_subnets}
        if len(unique_networks) > 1:
            result["is_dual_homed"] = True
            result["networks"] = active_subnets

        return result

    @staticmethod
    def _find_interesting_listeners(
        listening: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Flag listeners on well-known interesting ports."""
        interesting: list[dict[str, Any]] = []
        for entry in listening:
            port = entry.get("local_port")
            if port is not None and port in _INTERESTING_PORTS:
                entry_copy = dict(entry)
                entry_copy["service_guess"] = _INTERESTING_PORTS[port]
                interesting.append(entry_copy)
        return interesting

    @staticmethod
    def _split_address(addr: str) -> tuple[str, int | None]:
        """Split ``ip:port`` or ``[ipv6]:port`` into components."""
        if not addr or addr == "*:*":
            return "*", None

        # IPv6: [::]:port
        ipv6_match = re.match(r"\[(.+)\]:(\d+)", addr)
        if ipv6_match:
            ip = ipv6_match.group(1)
            port = int(ipv6_match.group(2))
            return ip, port

        # IPv4: ip:port  (split on last colon)
        if ":" in addr:
            ip, _, port_str = addr.rpartition(":")
            try:
                return ip, int(port_str)
            except ValueError:
                return addr, None

        return addr, None

    # ==================================================================
    # Formatting helpers
    # ==================================================================

    @staticmethod
    def _format_interfaces(interfaces: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] NETWORK INTERFACES", "-" * 40]
        if not interfaces:
            lines.append("    No interfaces found")
            return lines
        for iface in interfaces:
            lines.append(f"    {iface.get('name', 'Unknown')}")
            if iface.get("description"):
                lines.append(f"      Description:  {iface['description']}")
            if iface.get("mac_address"):
                lines.append(f"      MAC:          {iface['mac_address']}")
            for addr in iface.get("ipv4_addresses", []):
                mask = iface.get("subnet_mask", "")
                lines.append(f"      IPv4:         {addr} / {mask}")
            for addr in iface.get("ipv6_addresses", []):
                lines.append(f"      IPv6:         {addr}")
            if iface.get("gateways"):
                lines.append(f"      Gateway:      {', '.join(iface['gateways'])}")
            if iface.get("dns_servers"):
                lines.append(f"      DNS:          {', '.join(iface['dns_servers'])}")
            if iface.get("dhcp_enabled") is not None:
                lines.append(f"      DHCP:         {'Yes' if iface['dhcp_enabled'] else 'No'}")
            lines.append("")
        return lines

    @staticmethod
    def _format_routes(routes: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] ROUTING TABLE", "-" * 40]
        if not routes:
            lines.append("    No routes found")
            return lines
        lines.append(f"    {'Destination':<18} {'Netmask':<18} {'Gateway':<18} {'Interface':<18} {'Metric'}")
        lines.append(f"    {'-'*17:<18} {'-'*17:<18} {'-'*17:<18} {'-'*17:<18} {'------'}")
        for r in routes:
            lines.append(
                f"    {r.get('destination',''):<18} "
                f"{r.get('netmask',''):<18} "
                f"{r.get('gateway',''):<18} "
                f"{r.get('interface',''):<18} "
                f"{r.get('metric','')}"
            )
        return lines

    @staticmethod
    def _format_arp(arp_cache: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] ARP CACHE", "-" * 40]
        if not arp_cache:
            lines.append("    ARP cache is empty or not accessible")
            return lines
        lines.append(f"    {'IP Address':<18} {'MAC Address':<20} {'Type':<10} {'Interface'}")
        lines.append(f"    {'-'*17:<18} {'-'*19:<20} {'-'*9:<10} {'-'*15}")
        for entry in arp_cache:
            lines.append(
                f"    {entry.get('ip',''):<18} "
                f"{entry.get('mac',''):<20} "
                f"{entry.get('type',''):<10} "
                f"{entry.get('interface','')}"
            )
        return lines

    @staticmethod
    def _format_connections(
        listening: list[dict[str, Any]],
        established: list[dict[str, Any]],
    ) -> list[str]:
        lines = ["[*] NETWORK CONNECTIONS", "-" * 40]

        lines.append(f"    LISTENING ({len(listening)} entries):")
        lines.append(f"    {'Proto':<6} {'Local Address':<25} {'PID'}")
        lines.append(f"    {'-'*5:<6} {'-'*24:<25} {'-'*6}")
        for entry in listening[:50]:  # Cap display at 50
            local = f"{entry.get('local_address', '*')}:{entry.get('local_port', '*')}"
            lines.append(f"    {entry.get('protocol',''):<6} {local:<25} {entry.get('pid','')}")
        if len(listening) > 50:
            lines.append(f"    ... and {len(listening) - 50} more")

        lines.append("")
        lines.append(f"    ESTABLISHED ({len(established)} entries):")
        lines.append(f"    {'Proto':<6} {'Local Address':<25} {'Remote Address':<25} {'PID'}")
        lines.append(f"    {'-'*5:<6} {'-'*24:<25} {'-'*24:<25} {'-'*6}")
        for entry in established[:50]:
            local = f"{entry.get('local_address', '*')}:{entry.get('local_port', '*')}"
            remote = f"{entry.get('remote_address', '*')}:{entry.get('remote_port', '*')}"
            lines.append(
                f"    {entry.get('protocol',''):<6} {local:<25} {remote:<25} {entry.get('pid','')}"
            )
        if len(established) > 50:
            lines.append(f"    ... and {len(established) - 50} more")

        return lines

    @staticmethod
    def _format_firewall_rules(rules: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] FIREWALL RULES", "-" * 40]
        if not rules:
            lines.append("    No firewall rules found or access denied")
            return lines
        lines.append(f"    Total rules collected: {len(rules)}")
        # Show summary of enabled inbound allow rules (most interesting)
        inbound_allow = [
            r for r in rules
            if r.get("direction", "").lower() == "in"
            and r.get("action", "").lower() == "allow"
            and r.get("enabled", False)
        ]
        if inbound_allow:
            lines.append(f"    Enabled inbound ALLOW rules: {len(inbound_allow)}")
            for r in inbound_allow[:20]:
                port = r.get("local_port", "Any")
                proto = r.get("protocol", "Any")
                lines.append(f"      - {r.get('name', 'N/A')} ({proto}/{port})")
            if len(inbound_allow) > 20:
                lines.append(f"      ... and {len(inbound_allow) - 20} more")
        return lines

    @staticmethod
    def _format_proxy(proxy: dict[str, Any]) -> list[str]:
        lines = ["[*] PROXY SETTINGS", "-" * 40]
        if not proxy.get("configured"):
            lines.append("    No system proxy configured (direct access)")
        else:
            lines.append(f"    Proxy Server: {proxy.get('proxy_server', 'N/A')}")
            lines.append(f"    Bypass List:  {proxy.get('bypass_list', 'N/A')}")
        return lines

    @staticmethod
    def _format_dual_homed(dual_homed: dict[str, Any]) -> list[str]:
        lines = ["[!] DUAL-HOMED HOST DETECTED", "-" * 40]
        lines.append("    This host has interfaces in multiple network segments:")
        for net in dual_homed.get("networks", []):
            lines.append(
                f"      - {net['interface']}: {net['ip']} ({net['network']})"
            )
        lines.append("    [*] Potential pivot point for lateral movement")
        return lines

    @staticmethod
    def _format_interesting(interesting: list[dict[str, Any]]) -> list[str]:
        lines = ["[!] INTERESTING LISTENERS", "-" * 40]
        for entry in interesting:
            addr = entry.get("local_address", "*")
            port = entry.get("local_port", "?")
            svc = entry.get("service_guess", "Unknown")
            pid = entry.get("pid", "?")
            lines.append(f"    {addr}:{port} ({svc}) - PID {pid}")
        return lines


# ======================================================================
# Module-level utilities
# ======================================================================


def _compute_network(ip: str, mask: str) -> str | None:
    """Compute the network address from an IP and subnet mask.

    Returns a string like ``"192.168.1.0/24"`` or ``None`` on error.
    """
    try:
        ip_octets = [int(o) for o in ip.split(".")]
        mask_octets = [int(o) for o in mask.split(".")]
        if len(ip_octets) != 4 or len(mask_octets) != 4:
            return None
        net = [ip_octets[i] & mask_octets[i] for i in range(4)]
        # Count prefix length
        mask_int = 0
        for octet in mask_octets:
            mask_int = (mask_int << 8) | octet
        prefix = bin(mask_int).count("1")
        return f"{net[0]}.{net[1]}.{net[2]}.{net[3]}/{prefix}"
    except (ValueError, IndexError):
        return None
