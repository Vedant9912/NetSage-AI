"""
NetSage AI - Deterministic Rule Checker Engine
Author: Akash Verma
Module: src/checker.py
"""

import re
from typing import Dict, Any, List, Optional


class NetworkRuleChecker:
    """
    Deterministic rule engine that validates captured Cisco IOS CLI outputs
    using pattern matching and regex heuristics.
    """

    @staticmethod
    def _extract_interface(text: str, default: str = "GigabitEthernet0/0.10") -> str:
        match = re.search(
            r"\b((?:GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|Gi|Fa|Et|Se)\d+(?:/\d+)*(?:\.\d+)?)\b",
            text,
            re.IGNORECASE,
        )
        return match.group(1) if match else default

    def _check_admin_down(self, text: str) -> Optional[Dict[str, Any]]:
        m1 = re.search(
            r"\b((?:GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|Gi|Fa|Et|Se)\d+(?:/\d+)*(?:\.\d+)?)\s+is\s+administratively\s+down",
            text,
            re.IGNORECASE,
        )
        m2 = re.search(
            r"interface\s+((?:GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|Gi|Fa|Et|Se)\d+(?:/\d+)*(?:\.\d+)?)[^;\n]*;\s*(?:ip\s+address[^;\n]*;\s*)?shutdown\b",
            text,
            re.IGNORECASE,
        )
        match = m1 or m2
        if not match and not re.search(r"is\s+administratively\s+down", text, re.IGNORECASE):
            return None
        iface = match.group(1) if match else self._extract_interface(text, "GigabitEthernet0/0.10")
        return {
            "id": "RULE_ADMIN_DOWN",
            "finding": f"Interface {iface} is in an administratively shutdown state.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                "no shutdown",
                "end",
                "write memory",
            ],
        }

    def _check_nat_overload(self, text: str) -> Optional[Dict[str, Any]]:
        match = re.search(
            r"ip\s+nat\s+inside\s+source\s+list\s+(\d+)\s+interface\s+([^\s;]+)(.*)",
            text,
            re.IGNORECASE,
        )
        if not match:
            return None
        acl_num, iface, trailing = match.group(1), match.group(2), match.group(3)
        # Flag only if 'overload' is missing or explicitly noted as missing
        if re.match(r"^\s+overload\b", trailing, re.IGNORECASE) and "missing" not in trailing.lower():
            return None
        return {
            "id": "RULE_NAT_MISSING_OVERLOAD",
            "finding": f"Dynamic NAT on {iface} (ACL {acl_num}) is missing the 'overload' keyword (PAT).",
            "fix": [
                "configure terminal",
                f"no ip nat inside source list {acl_num} interface {iface}",
                f"ip nat inside source list {acl_num} interface {iface} overload",
                "end",
            ],
        }

    def _check_missing_encap(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"(?:encapsulation\s+dot1Q\s+missing|missing\s+encapsulation\s+dot1Q)", text, re.IGNORECASE):
            return None
        iface = self._extract_interface(text, "GigabitEthernet0/0.20")
        vlan_match = re.search(r"dot1Q\s+(\d+)|\.(\d+)\b", text, re.IGNORECASE)
        vlan = (vlan_match.group(1) or vlan_match.group(2)) if vlan_match else "20"
        return {
            "id": "RULE_MISSING_ENCAPSULATION",
            "finding": f"Router sub-interface {iface} is missing IEEE 802.1Q VLAN {vlan} encapsulation.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                f"encapsulation dot1Q {vlan}",
                f"ip address 192.168.{vlan}.1 255.255.255.0",
                "end",
            ],
        }

    def _check_err_disabled(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"err-disabled|PSECURE_VIOLATION", text, re.IGNORECASE):
            return None
        iface = self._extract_interface(text, "Fa0/3")
        return {
            "id": "RULE_ERR_DISABLED",
            "finding": f"Port security violation triggered an err-disabled state on {iface}.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                "shutdown",
                "no shutdown",
                "end",
            ],
        }

    def _check_cdp_disabled(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"CDP\s+is\s+not\s+enabled|\bno\s+cdp\s+run\b", text, re.IGNORECASE):
            return None
        return {
            "id": "RULE_CDP_DISABLED",
            "finding": "Cisco Discovery Protocol (CDP) is disabled globally on the device.",
            "fix": [
                "configure terminal",
                "cdp run",
                "end",
            ],
        }

    def _check_dhcp_exhaustion(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"leased\s+\d+;\s+zero\s+available", text, re.IGNORECASE):
            return None
        pool_match = re.search(r"ip\s+dhcp\s+pool\s+(\S+)", text, re.IGNORECASE)
        pool_name = pool_match.group(1).rstrip(";") if pool_match else "LAN_POOL"
        return {
            "id": "RULE_DHCP_EXHAUSTION",
            "finding": f"DHCP address pool '{pool_name}' scope is completely exhausted.",
            "fix": [
                "configure terminal",
                f"ip dhcp pool {pool_name}",
                "network 192.168.1.0 255.255.255.0",
                "default-router 192.168.1.1",
                "end",
            ],
        }

    def _check_dhcp_helper(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"missing\s+ip\s+helper-address", text, re.IGNORECASE):
            return None
        iface = self._extract_interface(text, "GigabitEthernet0/0")
        return {
            "id": "RULE_MISSING_DHCP_HELPER",
            "finding": f"DHCP relay (ip helper-address) is missing on {iface}.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                "ip helper-address 10.0.0.50",
                "end",
            ],
        }

    def _check_ospf_passive(self, text: str) -> Optional[Dict[str, Any]]:
        match = re.search(r"passive-interface\s+([^\s;]+)", text, re.IGNORECASE)
        if not match:
            return None
        iface = match.group(1)
        return {
            "id": "RULE_OSPF_PASSIVE",
            "finding": f"OSPF passive-interface enabled on active peering link {iface}.",
            "fix": [
                "configure terminal",
                "router ospf 1",
                f"no passive-interface {iface}",
                "end",
            ],
        }

    def _check_ospf_subnets(self, text: str) -> Optional[Dict[str, Any]]:
        match = re.search(r"redistribute\s+(eigrp|rip|bgp)\s+(\d+)[^;\n]*missing\s+subnets", text, re.IGNORECASE)
        if not match:
            return None
        proto, asn = match.group(1), match.group(2)
        return {
            "id": "RULE_OSPF_MISSING_SUBNETS",
            "finding": f"OSPF redistribution of {proto.upper()} {asn} is missing the 'subnets' keyword.",
            "fix": [
                "configure terminal",
                "router ospf 1",
                f"redistribute {proto} {asn} subnets",
                "end",
            ],
        }

    def _check_permissive_acl(self, text: str) -> Optional[Dict[str, Any]]:
        match = re.search(r"(?:access\s+list|access-list)\s+(\S+).*?permit\s+ip\s+(?:192\.168\.\d+\.\d+\s+\S+|any)\s+any", text, re.IGNORECASE)
        if not match:
            return None
        acl_name = match.group(1).rstrip(":")
        return {
            "id": "RULE_OVERLY_PERMISSIVE_ACL",
            "finding": f"ACL '{acl_name}' uses an overly permissive 'permit ip ... any' rule violating least privilege.",
            "fix": [
                "configure terminal",
                f"ip access-list extended {acl_name}",
                f"no permit ip any any",
                "permit tcp 192.168.50.0 0.0.0.255 any eq 80",
                "permit tcp 192.168.50.0 0.0.0.255 any eq 443",
                "deny ip any 10.0.0.0 0.255.255.255",
                "end",
            ],
        }

    def _check_trunk_vlan_missing(self, text: str) -> Optional[Dict[str, Any]]:
        match = re.search(r"VLAN\s+(\d+)\s+(?:missing|excluded)\s+from\s+(?:allowed|trunk)", text, re.IGNORECASE)
        if not match:
            return None
        vlan = match.group(1)
        iface = self._extract_interface(text, "GigabitEthernet0/1")
        return {
            "id": "RULE_TRUNK_VLAN_PRUNED",
            "finding": f"Required VLAN {vlan} is excluded from the trunk allowed VLAN list on {iface}.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                f"switchport trunk allowed vlan add {vlan}",
                "end",
            ],
        }

    def _check_nat_inside_missing(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"missing\s+ip\s+nat\s+inside", text, re.IGNORECASE):
            return None
        iface = self._extract_interface(text, "Gi0/0")
        return {
            "id": "RULE_MISSING_NAT_INSIDE",
            "finding": f"NAT direction 'ip nat inside' is missing on internal interface {iface}.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                "ip nat inside",
                "end",
            ],
        }

    def _check_ipv6_suppress_ra(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"ipv6\s+nd\s+suppress-ra", text, re.IGNORECASE):
            return None
        iface = self._extract_interface(text, "GigabitEthernet0/0")
        return {
            "id": "RULE_IPV6_RA_SUPPRESSED",
            "finding": f"IPv6 Router Advertisements (RA) are suppressed on {iface}.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                "no ipv6 nd suppress-ra",
                "end",
            ],
        }

    def _check_dai_untrusted(self, text: str) -> Optional[Dict[str, Any]]:
        if not re.search(r"ip\s+arp\s+inspection\s+trust\s+missing", text, re.IGNORECASE):
            return None
        iface = self._extract_interface(text, "GigabitEthernet0/1")
        return {
            "id": "RULE_DAI_TRUST_MISSING",
            "finding": f"Dynamic ARP Inspection trust is missing on uplink trunk {iface}.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                "ip arp inspection trust",
                "end",
            ],
        }

    def _check_duplicate_ip(self, text: str) -> Optional[Dict[str, Any]]:
        match = re.search(r"Duplicate\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+on\s+(\S+)", text, re.IGNORECASE)
        if not match:
            return None
        ip_addr, iface = match.group(1), match.group(2)
        return {
            "id": "RULE_DUPLICATE_IP",
            "finding": f"Duplicate IPv4 address {ip_addr} detected on {iface}.",
            "fix": [
                "! Reassign unique static IP or enable DHCP on conflicting host",
                "configure terminal",
                f"interface {iface}",
                "ip address dhcp",
                "end",
            ],
        }

    def _check_dtp_auto(self, text: str) -> Optional[Dict[str, Any]]:
        if len(re.findall(r"switchport\s+mode\s+dynamic\s+auto", text, re.IGNORECASE)) < 2:
            return None
        iface = self._extract_interface(text, "GigabitEthernet0/1")
        return {
            "id": "RULE_DTP_DYNAMIC_AUTO",
            "finding": "Both switches are set to 'dynamic auto', preventing DTP trunk negotiation.",
            "fix": [
                "configure terminal",
                f"interface {iface}",
                "switchport mode trunk",
                "end",
            ],
        }

    def evaluate(self, show_output: str, topology_note: str = "") -> Dict[str, Any]:
        """
        Scans CLI outputs and topology notes against the deterministic rules.
        """
        combined_text = f"{show_output} {topology_note}"
        findings: List[str] = []
        suggested_fixes: List[str] = []
        rule_ids: List[str] = []

        checkers = [
            self._check_admin_down,
            self._check_nat_overload,
            self._check_missing_encap,
            self._check_err_disabled,
            self._check_cdp_disabled,
            self._check_dhcp_exhaustion,
            self._check_dhcp_helper,
            self._check_ospf_passive,
            self._check_ospf_subnets,
            self._check_permissive_acl,
            self._check_trunk_vlan_missing,
            self._check_nat_inside_missing,
            self._check_ipv6_suppress_ra,
            self._check_dai_untrusted,
            self._check_duplicate_ip,
            self._check_dtp_auto,
        ]

        for fn in checkers:
            result = fn(combined_text)
            if result:
                rule_ids.append(result["id"])
                findings.append(result["finding"])
                suggested_fixes.extend(result["fix"])

        if findings:
            return {
                "flagged": True,
                "status": "Deterministic Rule Triggered",
                "rule_ids": rule_ids,
                "findings": findings,
                "suggested_fix": suggested_fixes,
            }

        return {
            "flagged": False,
            "status": "Deterministic Pass (No hard syntax errors detected)",
            "rule_ids": [],
            "findings": ["No static regex violations detected. Telemetry passed to AI Semantic Engine."],
            "suggested_fix": [],
        }
