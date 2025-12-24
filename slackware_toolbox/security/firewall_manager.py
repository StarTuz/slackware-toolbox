"""
Firewall Manager - Applies firewall rules safely with hardening profiles.
"""
import os
import tempfile
import datetime
from ..utils import run_command


class FirewallManager:
    """Manages firewall rules with safe application and rollback capabilities."""
    
    # Hardening profiles with recommended rules
    PROFILES = {
        "workstation": {
            "name": "Workstation",
            "description": "Desktop/laptop use. Blocks inbound, allows outbound.",
            "default_input": "DROP",
            "default_output": "ACCEPT",
            "default_forward": "DROP",
            "allow_inbound": [],  # No inbound services needed
            "notes": "Ideal for personal computers. Blocks all incoming connections.",
        },
        "server": {
            "name": "Server",
            "description": "Server use. Allows SSH, HTTP/S, blocks everything else.",
            "default_input": "DROP",
            "default_output": "ACCEPT",
            "default_forward": "DROP",
            "allow_inbound": [
                {"port": 22, "proto": "tcp", "name": "SSH"},
                {"port": 80, "proto": "tcp", "name": "HTTP"},
                {"port": 443, "proto": "tcp", "name": "HTTPS"},
            ],
            "notes": "Standard web server setup. Add more ports as needed.",
        },
        "paranoid": {
            "name": "Paranoid",
            "description": "Maximum security. Blocks inbound AND outbound except essential.",
            "default_input": "DROP",
            "default_output": "DROP",
            "default_forward": "DROP",
            "allow_inbound": [
                {"port": 22, "proto": "tcp", "name": "SSH"},
            ],
            "allow_outbound": [
                {"port": 53, "proto": "udp", "name": "DNS"},
                {"port": 53, "proto": "tcp", "name": "DNS"},
                {"port": 80, "proto": "tcp", "name": "HTTP"},
                {"port": 443, "proto": "tcp", "name": "HTTPS"},
                {"port": 123, "proto": "udp", "name": "NTP"},
            ],
            "notes": "Maximum security. May break some applications.",
        },
    }
    
    def __init__(self):
        self.backup_dir = "/var/backups/slackware-toolbox"
        self.rc_firewall = "/etc/rc.d/rc.firewall"
    
    def generate_iptables_rules(self, profile_name, custom_ports=None):
        """
        Generate iptables rules for a given profile.
        custom_ports: list of {"port": int, "proto": str, "name": str} to add
        """
        if profile_name not in self.PROFILES:
            raise ValueError(f"Unknown profile: {profile_name}")
        
        profile = self.PROFILES[profile_name]
        rules = []
        
        # Header
        rules.append("#!/bin/sh")
        rules.append(f"# Slackware Toolbox Firewall - {profile['name']} Profile")
        rules.append(f"# Generated: {datetime.datetime.now().isoformat()}")
        rules.append("")
        
        # Flush existing rules
        rules.append("# Flush existing rules")
        rules.append("iptables -F")
        rules.append("iptables -X")
        rules.append("iptables -t nat -F")
        rules.append("iptables -t nat -X")
        rules.append("")
        
        # Set default policies
        rules.append("# Set default policies")
        rules.append(f"iptables -P INPUT {profile['default_input']}")
        rules.append(f"iptables -P OUTPUT {profile['default_output']}")
        rules.append(f"iptables -P FORWARD {profile['default_forward']}")
        rules.append("")
        
        # Allow loopback
        rules.append("# Allow loopback interface")
        rules.append("iptables -A INPUT -i lo -j ACCEPT")
        rules.append("iptables -A OUTPUT -o lo -j ACCEPT")
        rules.append("")
        
        # Allow established connections
        rules.append("# Allow established and related connections")
        rules.append("iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT")
        rules.append("iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT")
        rules.append("")
        
        # Allow ICMP (ping) - rate limited
        rules.append("# Allow ICMP (ping) with rate limiting")
        rules.append("iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/s -j ACCEPT")
        rules.append("")
        
        # Inbound rules
        inbound_ports = profile.get("allow_inbound", [])
        if custom_ports:
            inbound_ports = inbound_ports + custom_ports
        
        if inbound_ports:
            rules.append("# Allow specific inbound services")
            for svc in inbound_ports:
                rules.append(f"# {svc['name']}")
                rules.append(f"iptables -A INPUT -p {svc['proto']} --dport {svc['port']} -j ACCEPT")
            rules.append("")
        
        # Outbound rules (only for paranoid profile)
        if profile.get("allow_outbound"):
            rules.append("# Allow specific outbound services (paranoid mode)")
            for svc in profile["allow_outbound"]:
                rules.append(f"# {svc['name']}")
                rules.append(f"iptables -A OUTPUT -p {svc['proto']} --dport {svc['port']} -j ACCEPT")
            rules.append("")
        
        # Log dropped packets (optional, configurable)
        rules.append("# Log dropped packets (last 5 per minute to avoid log flood)")
        rules.append("iptables -A INPUT -m limit --limit 5/min -j LOG --log-prefix 'iptables-dropped: ' --log-level 4")
        rules.append("")
        
        # Final drop (explicit, for clarity)
        rules.append("# Explicit drop for anything not matched")
        rules.append("iptables -A INPUT -j DROP")
        if profile.get("default_output") == "DROP":
            rules.append("iptables -A OUTPUT -j DROP")
        rules.append("")
        
        rules.append("echo 'Firewall rules applied successfully'")
        
        return "\n".join(rules)
    
    def preview_profile(self, profile_name, custom_ports=None):
        """Return the rules that would be applied (for preview)."""
        return self.generate_iptables_rules(profile_name, custom_ports)
    
    def backup_current_rules(self):
        """Backup current iptables rules before making changes."""
        # Create backup directory if needed
        try:
            run_command(f"mkdir -p {self.backup_dir}", root=True)
        except:
            pass
        
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_file = f"{self.backup_dir}/iptables_backup_{timestamp}.rules"
        
        try:
            # Save current rules
            rules = run_command("iptables-save", root=True)
            
            # Write to temp file then move (for root write)
            with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
                tmp.write(rules)
                tmp_path = tmp.name
            
            run_command(f"cp {tmp_path} {backup_file}", root=True)
            run_command(f"rm {tmp_path}")
            
            return backup_file
        except Exception as e:
            return None
    
    def restore_backup(self, backup_file):
        """Restore iptables rules from a backup file."""
        try:
            run_command(f"iptables-restore < {backup_file}", root=True)
            return True
        except:
            return False
    
    def apply_profile(self, profile_name, custom_ports=None, make_persistent=True):
        """
        Apply a hardening profile.
        Returns (success, message)
        """
        # Backup current rules first
        backup = self.backup_current_rules()
        if backup:
            backup_msg = f"Backup saved: {backup}"
        else:
            backup_msg = "Warning: Could not create backup"
        
        # Generate rules
        try:
            rules_script = self.generate_iptables_rules(profile_name, custom_ports)
        except ValueError as e:
            return False, str(e)
        
        # Write script to temp file and execute
        try:
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.sh') as tmp:
                tmp.write(rules_script)
                tmp_path = tmp.name
            
            run_command(f"chmod +x {tmp_path}", root=True)
            result = run_command(f"sh {tmp_path}", root=True)
            run_command(f"rm {tmp_path}")
            
            # Make persistent by saving to rc.firewall
            if make_persistent:
                self._save_to_rc_firewall(rules_script)
            
            return True, f"Profile '{profile_name}' applied. {backup_msg}"
            
        except Exception as e:
            # Try to restore backup on failure
            if backup:
                self.restore_backup(backup)
            return False, f"Failed to apply rules: {e}"
    
    def _save_to_rc_firewall(self, rules_script):
        """Save rules to /etc/rc.d/rc.firewall for persistence."""
        try:
            with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
                tmp.write(rules_script)
                tmp_path = tmp.name
            
            run_command(f"cp {tmp_path} {self.rc_firewall}", root=True)
            run_command(f"chmod +x {self.rc_firewall}", root=True)
            run_command(f"rm {tmp_path}")
            return True
        except:
            return False
    
    def add_port(self, port, proto="tcp", position="append"):
        """Add a single port rule to running iptables."""
        try:
            if position == "append":
                run_command(f"iptables -A INPUT -p {proto} --dport {port} -j ACCEPT", root=True)
            else:
                run_command(f"iptables -I INPUT 1 -p {proto} --dport {port} -j ACCEPT", root=True)
            return True
        except:
            return False
    
    def remove_port(self, port, proto="tcp"):
        """Remove a port rule from running iptables."""
        try:
            run_command(f"iptables -D INPUT -p {proto} --dport {port} -j ACCEPT", root=True)
            return True
        except:
            return False
    
    def get_available_profiles(self):
        """Return list of available profiles with descriptions."""
        return [
            {
                "id": pid,
                "name": p["name"],
                "description": p["description"],
                "notes": p["notes"],
            }
            for pid, p in self.PROFILES.items()
        ]
    
    def flush_all(self):
        """Flush all iptables rules and set ACCEPT policies (DANGEROUS!)."""
        try:
            run_command("iptables -F", root=True)
            run_command("iptables -X", root=True)
            run_command("iptables -P INPUT ACCEPT", root=True)
            run_command("iptables -P OUTPUT ACCEPT", root=True)
            run_command("iptables -P FORWARD ACCEPT", root=True)
            return True, "All rules flushed. System is now open!"
        except Exception as e:
            return False, f"Failed to flush: {e}"
