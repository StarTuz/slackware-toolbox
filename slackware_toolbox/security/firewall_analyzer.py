"""
Firewall Analyzer - Detects firewall backend and parses rules.
"""
import re
from ..utils import run_command


class FirewallAnalyzer:
    """Analyzes the current firewall configuration (iptables/firewalld)."""
    
    def __init__(self):
        self.backend = None  # 'iptables', 'firewalld', or None
        self.is_active = False
        self.rules = []
        self.default_policies = {}
        self.zones = {}  # For firewalld
    
    def detect_backend(self):
        """Detect which firewall backend is in use."""
        # Check if firewalld is running
        try:
            result = run_command("firewall-cmd --state")
            if "running" in result.lower():
                self.backend = "firewalld"
                self.is_active = True
                return "firewalld"
        except:
            pass
        
        # Check if iptables has rules (more than just default empty chains)
        try:
            result = run_command("iptables -L -n")
            # Count non-empty lines (excluding headers)
            rule_count = 0
            for line in result.splitlines():
                if line.strip() and not line.startswith("Chain") and not line.startswith("target"):
                    rule_count += 1
            
            if rule_count > 0:
                self.backend = "iptables"
                self.is_active = True
                return "iptables"
            else:
                self.backend = "iptables"
                self.is_active = False  # iptables exists but no rules
                return "iptables"
        except:
            pass
        
        self.backend = None
        self.is_active = False
        return None
    
    def analyze(self):
        """Analyze the current firewall configuration."""
        self.detect_backend()
        
        if self.backend == "firewalld":
            return self._analyze_firewalld()
        elif self.backend == "iptables":
            return self._analyze_iptables()
        else:
            return {
                "backend": None,
                "is_active": False,
                "status": "No firewall detected",
                "rules": [],
                "issues": ["No active firewall detected - system is unprotected"]
            }
    
    def _analyze_iptables(self):
        """Analyze iptables rules."""
        self.rules = []
        self.default_policies = {}
        issues = []
        
        try:
            # Get verbose rules with packet counts
            output = run_command("iptables -L -n -v --line-numbers")
        except:
            return {"backend": "iptables", "is_active": False, "error": "Cannot read iptables rules"}
        
        current_chain = None
        
        for line in output.splitlines():
            line = line.strip()
            
            # Parse chain header: "Chain INPUT (policy ACCEPT 0 packets, 0 bytes)"
            chain_match = re.match(r'Chain (\w+) \(policy (\w+)', line)
            if chain_match:
                current_chain = chain_match.group(1)
                policy = chain_match.group(2)
                self.default_policies[current_chain] = policy
                
                # Check for insecure default policies
                if current_chain in ["INPUT", "FORWARD"] and policy == "ACCEPT":
                    issues.append(f"⚠️ {current_chain} chain has ACCEPT default policy - dangerous!")
                continue
            
            # Skip header line
            if line.startswith("num") or line.startswith("pkts") or not line:
                continue
            
            # Parse rule lines
            # Format: num  pkts bytes target  prot opt in  out  source   destination  extras
            parts = line.split()
            if len(parts) >= 9 and parts[0].isdigit():
                rule = {
                    "chain": current_chain,
                    "num": int(parts[0]),
                    "packets": parts[1],
                    "bytes": parts[2],
                    "target": parts[3],
                    "protocol": parts[4],
                    "opt": parts[5],
                    "in_iface": parts[6],
                    "out_iface": parts[7],
                    "source": parts[8],
                    "destination": parts[9] if len(parts) > 9 else "0.0.0.0/0",
                    "extras": " ".join(parts[10:]) if len(parts) > 10 else "",
                }
                self.rules.append(rule)
        
        # Check for essential rules
        has_established = any("ESTABLISHED" in r.get("extras", "") for r in self.rules)
        has_loopback = any(r.get("in_iface") == "lo" and r.get("target") == "ACCEPT" 
                          for r in self.rules if r.get("chain") == "INPUT")
        
        if not has_established:
            issues.append("⚠️ No ESTABLISHED,RELATED rule - may break existing connections")
        if not has_loopback:
            issues.append("⚠️ No loopback (lo) accept rule - may break local services")
        
        return {
            "backend": "iptables",
            "is_active": self.is_active,
            "default_policies": self.default_policies,
            "rule_count": len(self.rules),
            "rules": self.rules,
            "issues": issues,
            "has_established_rule": has_established,
            "has_loopback_rule": has_loopback,
        }
    
    def _analyze_firewalld(self):
        """Analyze firewalld configuration."""
        self.zones = {}
        issues = []
        
        try:
            # Get default zone
            default_zone = run_command("firewall-cmd --get-default-zone").strip()
            
            # Get active zones
            active_zones = run_command("firewall-cmd --get-active-zones")
            
            # Get full config for default zone
            zone_config = run_command(f"firewall-cmd --zone={default_zone} --list-all")
            
            # Parse zone config
            zone_data = self._parse_firewalld_zone(zone_config)
            self.zones[default_zone] = zone_data
            
            # Check for issues
            if "ssh" not in zone_data.get("services", []):
                issues.append("⚠️ SSH not explicitly allowed in default zone")
            
            # Check for risky services
            risky_services = ["telnet", "rsh", "rlogin", "tftp"]
            for svc in risky_services:
                if svc in zone_data.get("services", []):
                    issues.append(f"🔴 Risky service '{svc}' is allowed - consider removing")
            
            return {
                "backend": "firewalld",
                "is_active": True,
                "default_zone": default_zone,
                "zones": self.zones,
                "services": zone_data.get("services", []),
                "ports": zone_data.get("ports", []),
                "issues": issues,
            }
            
        except Exception as e:
            return {
                "backend": "firewalld",
                "is_active": False,
                "error": str(e),
                "issues": ["Cannot analyze firewalld configuration"]
            }
    
    def _parse_firewalld_zone(self, zone_output):
        """Parse firewall-cmd --list-all output."""
        zone_data = {
            "target": "default",
            "services": [],
            "ports": [],
            "protocols": [],
            "masquerade": False,
            "rich_rules": [],
        }
        
        for line in zone_output.splitlines():
            line = line.strip()
            
            if line.startswith("target:"):
                zone_data["target"] = line.split(":", 1)[1].strip()
            elif line.startswith("services:"):
                services = line.split(":", 1)[1].strip()
                zone_data["services"] = services.split() if services else []
            elif line.startswith("ports:"):
                ports = line.split(":", 1)[1].strip()
                zone_data["ports"] = ports.split() if ports else []
            elif line.startswith("protocols:"):
                protocols = line.split(":", 1)[1].strip()
                zone_data["protocols"] = protocols.split() if protocols else []
            elif line.startswith("masquerade:"):
                zone_data["masquerade"] = "yes" in line.lower()
            elif line.startswith("rich rules:"):
                # Rich rules can span multiple lines, simplified here
                pass
        
        return zone_data
    
    def get_protected_ports(self):
        """Return list of ports that have firewall protection."""
        protected = []
        
        if self.backend == "iptables":
            for rule in self.rules:
                if rule.get("chain") == "INPUT" and rule.get("target") == "ACCEPT":
                    # Extract port from dpt:PORT in extras
                    dpt_match = re.search(r'dpt:(\d+)', rule.get("extras", ""))
                    if dpt_match:
                        protected.append(int(dpt_match.group(1)))
        
        elif self.backend == "firewalld":
            # Map common services to ports
            service_ports = {
                "ssh": 22, "http": 80, "https": 443, "smtp": 25,
                "dns": 53, "ftp": 21, "mysql": 3306, "postgresql": 5432,
            }
            for zone_data in self.zones.values():
                for svc in zone_data.get("services", []):
                    if svc in service_ports:
                        protected.append(service_ports[svc])
                # Also add explicitly opened ports
                for port_spec in zone_data.get("ports", []):
                    port_match = re.match(r'(\d+)/', port_spec)
                    if port_match:
                        protected.append(int(port_match.group(1)))
        
        return list(set(protected))
    
    def get_status_summary(self):
        """Return a brief status summary."""
        if not self.backend:
            self.detect_backend()
        
        if not self.backend:
            return "❌ No firewall detected"
        elif not self.is_active:
            return f"⚠️ {self.backend} installed but not active"
        else:
            return f"✅ {self.backend} active"
