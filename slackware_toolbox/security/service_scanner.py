"""
Service Scanner - Detects listening ports and maps them to services/processes.
"""
import re
from ..utils import run_command


class ServiceScanner:
    """Scans for listening network services and analyzes their security posture."""
    
    # Common service classifications
    SERVICE_INFO = {
        22: {"name": "SSH", "category": "remote_access", "risk": "medium", "notes": "Secure if properly configured"},
        23: {"name": "Telnet", "category": "remote_access", "risk": "critical", "notes": "Unencrypted - disable immediately"},
        25: {"name": "SMTP", "category": "mail", "risk": "medium", "notes": "Should be localhost-only unless mail server"},
        53: {"name": "DNS", "category": "network", "risk": "low", "notes": "Usually safe if resolver only"},
        80: {"name": "HTTP", "category": "web", "risk": "low", "notes": "Consider HTTPS redirect"},
        443: {"name": "HTTPS", "category": "web", "risk": "low", "notes": "Secure"},
        110: {"name": "POP3", "category": "mail", "risk": "high", "notes": "Unencrypted - use POP3S"},
        143: {"name": "IMAP", "category": "mail", "risk": "high", "notes": "Unencrypted - use IMAPS"},
        993: {"name": "IMAPS", "category": "mail", "risk": "low", "notes": "Secure"},
        995: {"name": "POP3S", "category": "mail", "risk": "low", "notes": "Secure"},
        3306: {"name": "MySQL", "category": "database", "risk": "critical", "notes": "Should NEVER be exposed externally"},
        5432: {"name": "PostgreSQL", "category": "database", "risk": "critical", "notes": "Should NEVER be exposed externally"},
        6379: {"name": "Redis", "category": "database", "risk": "critical", "notes": "Should NEVER be exposed externally"},
        27017: {"name": "MongoDB", "category": "database", "risk": "critical", "notes": "Should NEVER be exposed externally"},
        5900: {"name": "VNC", "category": "remote_access", "risk": "high", "notes": "Use SSH tunnel instead"},
        5901: {"name": "VNC", "category": "remote_access", "risk": "high", "notes": "Use SSH tunnel instead"},
        3389: {"name": "RDP", "category": "remote_access", "risk": "high", "notes": "Windows Remote Desktop"},
        631: {"name": "CUPS", "category": "printing", "risk": "low", "notes": "Printing service"},
        111: {"name": "RPC", "category": "legacy", "risk": "high", "notes": "Consider disabling if not needed"},
        2049: {"name": "NFS", "category": "file_sharing", "risk": "high", "notes": "Restrict to trusted networks"},
        139: {"name": "NetBIOS", "category": "file_sharing", "risk": "high", "notes": "Windows sharing - block externally"},
        445: {"name": "SMB", "category": "file_sharing", "risk": "high", "notes": "Windows sharing - block externally"},
        8080: {"name": "HTTP-Alt", "category": "web", "risk": "low", "notes": "Alternative HTTP port"},
        8443: {"name": "HTTPS-Alt", "category": "web", "risk": "low", "notes": "Alternative HTTPS port"},
        10050: {"name": "Zabbix-Agent", "category": "monitoring", "risk": "low", "notes": "Zabbix monitoring agent"},
        10051: {"name": "Zabbix-Server", "category": "monitoring", "risk": "low", "notes": "Zabbix server"},
    }
    
    def __init__(self):
        self.services = []
    
    def scan(self):
        """
        Scan for listening TCP and UDP ports.
        Returns a list of dictionaries with service information.
        """
        self.services = []
        
        # Try ss first with absolute path (may be in /sbin which isn't in user PATH)
        # Then fall back to netstat
        ss_paths = ["/sbin/ss", "/usr/sbin/ss", "ss"]
        netstat_paths = ["/bin/netstat", "/usr/bin/netstat", "netstat"]
        
        ss_output = None
        for ss_cmd in ss_paths:
            try:
                output = run_command(f"{ss_cmd} -tulnp")
                if output and not output.startswith("Error:") and "Netid" in output:
                    ss_output = output
                    break
            except:
                continue
        
        if ss_output:
            self._parse_ss_output(ss_output)
        else:
            # Fallback to netstat
            for netstat_cmd in netstat_paths:
                try:
                    output = run_command(f"{netstat_cmd} -tulnp")
                    if output and not output.startswith("Error:") and "Proto" in output:
                        self._parse_netstat_output(output)
                        break
                except:
                    continue
        
        return self.services
    
    def _parse_ss_output(self, output):
        """Parse ss -tulnp output."""
        lines = output.splitlines()
        if not lines:
            return
            
        for line in lines[1:]:  # Skip header
            if not line.strip():
                continue
            
            # ss output format (space-padded columns):
            # Netid State  Recv-Q Send-Q  Local Address:Port  Peer Address:Port  Process
            # We need to parse carefully due to variable spacing
            
            parts = line.split()
            if len(parts) < 5:
                continue
            
            proto = parts[0]  # tcp, udp, etc.
            state = parts[1]  # LISTEN, UNCONN, etc.
            
            # Local address:port is typically parts[4] but can vary
            # Look for the field that contains an address:port pattern
            local_addr_port = None
            for i, part in enumerate(parts[4:], start=4):
                if ':' in part and not part.startswith('users:'):
                    local_addr_port = part
                    break
            
            if not local_addr_port:
                continue
            
            # Parse address and port - handle IPv6 and IPv4
            try:
                if local_addr_port.startswith('['):
                    # IPv6: [::1]:port or [::]:port
                    if ']:' in local_addr_port:
                        addr, port = local_addr_port.rsplit(':', 1)
                    else:
                        continue
                else:
                    # IPv4: 0.0.0.0:port or 127.0.0.1:port
                    if ':' in local_addr_port:
                        addr, port = local_addr_port.rsplit(':', 1)
                    else:
                        continue
                
                port = int(port)
            except (ValueError, IndexError):
                continue
            
            # Extract process info if present
            process_info = ""
            for part in parts:
                if 'users:' in part:
                    process_info = part
                    break
            process_name = self._extract_process_name(process_info)
            
            # Determine if externally accessible
            is_external = addr in ["0.0.0.0", "*", "[::]", "::", "[::ffff:0.0.0.0]"]
            is_localhost = addr in ["127.0.0.1", "::1", "[::1]"]
            
            # Get service info
            svc_info = self.SERVICE_INFO.get(port, {
                "name": f"Unknown ({port})",
                "category": "unknown",
                "risk": "unknown",
                "notes": "Unknown service - investigate"
            })
            
            # Adjust risk based on binding
            risk = svc_info["risk"]
            if is_localhost and risk in ["high", "critical"]:
                risk = "low"  # Localhost binding mitigates risk
            elif is_external and risk == "low":
                risk = "medium"  # External exposure increases risk
            
            self.services.append({
                "port": port,
                "protocol": proto.upper(),
                "address": addr,
                "state": state,
                "process": process_name,
                "service_name": svc_info["name"],
                "category": svc_info["category"],
                "risk": risk,
                "notes": svc_info["notes"],
                "is_external": is_external,
                "is_localhost": is_localhost,
            })
    
    def _parse_netstat_output(self, output):
        """Parse netstat -tulnp output (fallback)."""
        for line in output.splitlines()[2:]:  # Skip headers
            if not line.strip():
                continue
            
            parts = line.split()
            if len(parts) < 6:
                continue
            
            proto = parts[0]
            local_addr = parts[3]
            state = parts[5] if proto.startswith("tcp") else "UNCONN"
            process_info = parts[6] if len(parts) > 6 else ""
            
            # Parse address and port
            addr, port = local_addr.rsplit(":", 1)
            try:
                port = int(port)
            except ValueError:
                continue
            
            is_external = addr in ["0.0.0.0", "::"]
            is_localhost = addr in ["127.0.0.1", "::1"]
            
            svc_info = self.SERVICE_INFO.get(port, {
                "name": f"Unknown ({port})",
                "category": "unknown",
                "risk": "unknown",
                "notes": "Unknown service"
            })
            
            self.services.append({
                "port": port,
                "protocol": proto.upper(),
                "address": addr,
                "state": state,
                "process": process_info.split("/")[-1] if "/" in process_info else process_info,
                "service_name": svc_info["name"],
                "category": svc_info["category"],
                "risk": svc_info["risk"],
                "notes": svc_info["notes"],
                "is_external": is_external,
                "is_localhost": is_localhost,
            })
    
    def _extract_process_name(self, process_info):
        """Extract process name from ss users: field."""
        # Format: users:(("sshd",pid=1234,fd=3))
        match = re.search(r'\("([^"]+)"', process_info)
        if match:
            return match.group(1)
        return "unknown"
    
    def get_critical_findings(self):
        """Return services with critical or high risk."""
        return [s for s in self.services if s["risk"] in ["critical", "high"]]
    
    def get_external_services(self):
        """Return services bound to external addresses."""
        return [s for s in self.services if s["is_external"]]
    
    def get_unprotected_services(self, protected_ports):
        """
        Return external services not in the protected_ports list.
        protected_ports: list of ports that have firewall rules.
        """
        return [s for s in self.services 
                if s["is_external"] and s["port"] not in protected_ports]
    
    def generate_report(self):
        """Generate a summary report of the scan."""
        if not self.services:
            self.scan()
        
        total = len(self.services)
        external = len(self.get_external_services())
        critical = len([s for s in self.services if s["risk"] == "critical"])
        high = len([s for s in self.services if s["risk"] == "high"])
        
        return {
            "total_services": total,
            "external_services": external,
            "critical_risk": critical,
            "high_risk": high,
            "services": self.services,
        }
