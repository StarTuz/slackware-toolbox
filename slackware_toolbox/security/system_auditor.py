"""
System Auditor - Security auditing with Lynis integration and custom CIS checks.
"""
import os
import re
import json
from datetime import datetime
from ..utils import run_command, run_command_with_status


class SystemAuditor:
    """Performs security audits using Lynis and custom CIS benchmark checks."""
    
    def __init__(self):
        self.lynis_installed = False
        self.lynis_path = None
        self.last_scan_results = None
        self.hardening_score = 0
        self._detect_lynis()
    
    def _detect_lynis(self):
        """Detect if Lynis is installed."""
        lynis_paths = ["/usr/bin/lynis", "/usr/local/bin/lynis", "/opt/lynis/lynis"]
        
        for path in lynis_paths:
            if os.path.exists(path):
                self.lynis_installed = True
                self.lynis_path = path
                return
        
        # Try which command
        try:
            result = run_command("which lynis")
            if result and not result.startswith("Error:") and os.path.exists(result.strip()):
                self.lynis_installed = True
                self.lynis_path = result.strip()
        except:
            pass
    
    def is_lynis_available(self):
        """Check if Lynis is available."""
        return self.lynis_installed
    
    def get_lynis_install_instructions(self):
        """Return instructions for installing Lynis on Slackware."""
        return """
Lynis Installation Options for Slackware:

1. SlackBuilds.org (Recommended):
   - Download lynis SlackBuild from slackbuilds.org
   - sbopkg -i lynis

2. Manual Installation:
   cd /opt
   git clone https://github.com/CISOfy/lynis
   ln -s /opt/lynis/lynis /usr/local/bin/lynis

3. From Source:
   wget https://cisofy.com/files/lynis-3.0.9.tar.gz
   tar -xzf lynis-3.0.9.tar.gz -C /opt
   ln -s /opt/lynis/lynis /usr/local/bin/lynis
"""
    
    def run_lynis_audit(self, quick=True):
        """
        Run a Lynis security audit.
        Returns dict with results or error info.
        """
        if not self.lynis_installed:
            return {
                "success": False,
                "error": "Lynis is not installed",
                "install_instructions": self.get_lynis_install_instructions()
            }
        
        # Build command
        cmd = f"{self.lynis_path} audit system --no-colors"
        if quick:
            cmd += " --quick"
        
        try:
            output = run_command(cmd, root=True)
            return self._parse_lynis_output(output)
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def _parse_lynis_output(self, output):
        """Parse Lynis audit output."""
        results = {
            "success": True,
            "timestamp": datetime.now().isoformat(),
            "hardening_index": 0,
            "warnings": [],
            "suggestions": [],
            "tests_performed": 0,
            "plugins_enabled": 0,
        }
        
        for line in output.splitlines():
            # Hardening index
            if "Hardening index" in line:
                match = re.search(r'(\d+)', line)
                if match:
                    results["hardening_index"] = int(match.group(1))
                    self.hardening_score = results["hardening_index"]
            
            # Warnings
            elif line.strip().startswith("! ") or "Warning:" in line:
                results["warnings"].append(line.strip())
            
            # Suggestions
            elif line.strip().startswith("* ") or "Suggestion:" in line:
                results["suggestions"].append(line.strip())
            
            # Tests performed
            elif "Tests performed" in line:
                match = re.search(r'(\d+)', line)
                if match:
                    results["tests_performed"] = int(match.group(1))
        
        self.last_scan_results = results
        return results


class CISChecker:
    """Custom CIS Benchmark checks optimized for Slackware."""
    
    # Check definitions with remediation commands
    CHECKS = [
        {
            "id": "CIS-1.1",
            "category": "Filesystem",
            "title": "Ensure separate partition exists for /tmp",
            "description": "/tmp should be on a separate partition for security",
            "severity": "medium",
            "check_cmd": "mount | grep ' /tmp '",
            "pass_if": "contains:/tmp",
            "remediation": "Add /tmp partition during installation or use tmpfs",
            "fix_cmd": None  # Requires manual intervention
        },
        {
            "id": "CIS-2.1",
            "category": "Services",
            "title": "Ensure inetd is not enabled",
            "description": "inetd is a legacy super-server that should be disabled",
            "severity": "high",
            "check_cmd": "ls /etc/rc.d/rc.inetd 2>/dev/null && cat /etc/rc.d/rc.inetd | head -1",
            "pass_if": "not_executable",
            "remediation": "chmod -x /etc/rc.d/rc.inetd",
            "fix_cmd": "chmod -x /etc/rc.d/rc.inetd"
        },
        {
            "id": "CIS-3.1",
            "category": "Network",
            "title": "Ensure IP forwarding is disabled",
            "description": "IP forwarding should be disabled unless system is a router",
            "severity": "medium",
            "check_cmd": "cat /proc/sys/net/ipv4/ip_forward",
            "pass_if": "equals:0",
            "remediation": "echo 0 > /proc/sys/net/ipv4/ip_forward",
            "fix_cmd": "echo 0 > /proc/sys/net/ipv4/ip_forward"
        },
        {
            "id": "CIS-3.2",
            "category": "Network",
            "title": "Ensure ICMP redirects are not accepted",
            "description": "ICMP redirects can be used for MITM attacks",
            "severity": "medium",
            "check_cmd": "cat /proc/sys/net/ipv4/conf/all/accept_redirects",
            "pass_if": "equals:0",
            "remediation": "echo 0 > /proc/sys/net/ipv4/conf/all/accept_redirects",
            "fix_cmd": "echo 0 > /proc/sys/net/ipv4/conf/all/accept_redirects"
        },
        {
            "id": "CIS-4.1",
            "category": "SSH",
            "title": "Ensure SSH root login is disabled",
            "description": "Direct root login via SSH should be disabled",
            "severity": "critical",
            "check_cmd": "grep -E '^\\s*PermitRootLogin' /etc/ssh/sshd_config",
            "pass_if": "contains:no",
            "remediation": "Set PermitRootLogin no in /etc/ssh/sshd_config",
            "fix_cmd": "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config"
        },
        {
            "id": "CIS-4.2",
            "category": "SSH",
            "title": "Ensure SSH Protocol is set to 2",
            "description": "SSH Protocol 1 is insecure and should not be used",
            "severity": "critical",
            "check_cmd": "grep -E '^\\s*Protocol' /etc/ssh/sshd_config 2>/dev/null || echo 'Protocol 2'",
            "pass_if": "contains:2",
            "remediation": "Ensure Protocol 2 in sshd_config (default in modern SSH)",
            "fix_cmd": None  # Usually default
        },
        {
            "id": "CIS-4.3",
            "category": "SSH",
            "title": "Ensure SSH MaxAuthTries is set to 4 or less",
            "description": "Limit authentication attempts to prevent brute force",
            "severity": "medium",
            "check_cmd": "grep -E '^\\s*MaxAuthTries' /etc/ssh/sshd_config",
            "pass_if": "max_value:4",
            "remediation": "Set MaxAuthTries 4 in /etc/ssh/sshd_config",
            "fix_cmd": "grep -q '^MaxAuthTries' /etc/ssh/sshd_config && sed -i 's/^MaxAuthTries.*/MaxAuthTries 4/' /etc/ssh/sshd_config || echo 'MaxAuthTries 4' >> /etc/ssh/sshd_config"
        },
        {
            "id": "CIS-5.1",
            "category": "Authentication",
            "title": "Ensure password expiration is 365 days or less",
            "description": "Passwords should expire periodically",
            "severity": "medium",
            "check_cmd": "grep PASS_MAX_DAYS /etc/login.defs | grep -v '^#'",
            "pass_if": "max_value:365",
            "remediation": "Set PASS_MAX_DAYS 365 in /etc/login.defs",
            "fix_cmd": "sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/' /etc/login.defs"
        },
        {
            "id": "CIS-5.2",
            "category": "Authentication",
            "title": "Ensure no users have empty passwords",
            "description": "Accounts with empty passwords are a critical security risk",
            "severity": "critical",
            "check_cmd": "awk -F: '($2 == \"\") {print $1}' /etc/shadow",
            "pass_if": "empty",
            "remediation": "Set passwords for all accounts or lock them",
            "fix_cmd": None  # Requires per-user action
        },
        {
            "id": "CIS-6.1",
            "category": "Logging",
            "title": "Ensure syslog is installed and running",
            "description": "System logging is essential for security monitoring",
            "severity": "high",
            "check_cmd": "ps aux | grep -E 'syslog|rsyslog' | grep -v grep",
            "pass_if": "not_empty",
            "remediation": "Start syslogd: /etc/rc.d/rc.syslog start",
            "fix_cmd": "/etc/rc.d/rc.syslog start"
        },
        {
            "id": "CIS-7.1",
            "category": "Permissions",
            "title": "Ensure permissions on /etc/passwd are configured",
            "description": "/etc/passwd should be readable but not writable by everyone",
            "severity": "high",
            "check_cmd": "stat -c '%a' /etc/passwd",
            "pass_if": "equals:644",
            "remediation": "chmod 644 /etc/passwd",
            "fix_cmd": "chmod 644 /etc/passwd"
        },
        {
            "id": "CIS-7.2",
            "category": "Permissions",
            "title": "Ensure permissions on /etc/shadow are configured",
            "description": "/etc/shadow should only be readable by root",
            "severity": "critical",
            "check_cmd": "stat -c '%a' /etc/shadow",
            "pass_if": "equals:640",
            "remediation": "chmod 640 /etc/shadow",
            "fix_cmd": "chmod 640 /etc/shadow"
        },
    ]
    
    def __init__(self):
        self.results = []
    
    def run_all_checks(self):
        """Run all CIS benchmark checks."""
        self.results = []
        
        for check in self.CHECKS:
            result = self._run_check(check)
            self.results.append(result)
        
        return self.results
    
    def _run_check(self, check):
        """Run a single CIS check."""
        result = {
            "id": check["id"],
            "category": check["category"],
            "title": check["title"],
            "description": check["description"],
            "severity": check["severity"],
            "passed": False,
            "output": "",
            "remediation": check["remediation"],
            "fix_cmd": check.get("fix_cmd"),
        }
        
        try:
            output = run_command(check["check_cmd"])
            result["output"] = output
            
            # Evaluate pass condition
            pass_if = check["pass_if"]
            
            if pass_if.startswith("contains:"):
                expected = pass_if.split(":", 1)[1]
                result["passed"] = expected.lower() in output.lower()
            
            elif pass_if.startswith("equals:"):
                expected = pass_if.split(":", 1)[1]
                result["passed"] = output.strip() == expected
            
            elif pass_if == "empty":
                result["passed"] = not output.strip()
            
            elif pass_if == "not_empty":
                result["passed"] = bool(output.strip()) and not output.startswith("Error:")
            
            elif pass_if == "not_executable":
                # Check if the rc script is not executable
                result["passed"] = not os.access("/etc/rc.d/rc.inetd", os.X_OK)
            
            elif pass_if.startswith("max_value:"):
                max_val = int(pass_if.split(":", 1)[1])
                # Extract number from output
                match = re.search(r'(\d+)', output)
                if match:
                    actual_val = int(match.group(1))
                    result["passed"] = actual_val <= max_val
                else:
                    result["passed"] = False
            
        except Exception as e:
            result["output"] = f"Error: {str(e)}"
            result["passed"] = False
        
        return result
    
    def get_summary(self):
        """Get a summary of check results."""
        if not self.results:
            self.run_all_checks()
        
        total = len(self.results)
        passed = sum(1 for r in self.results if r["passed"])
        failed = total - passed
        
        critical = sum(1 for r in self.results if not r["passed"] and r["severity"] == "critical")
        high = sum(1 for r in self.results if not r["passed"] and r["severity"] == "high")
        medium = sum(1 for r in self.results if not r["passed"] and r["severity"] == "medium")
        
        # Calculate score (0-100)
        if total > 0:
            score = int((passed / total) * 100)
        else:
            score = 0
        
        return {
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "critical_failed": critical,
            "high_failed": high,
            "medium_failed": medium,
            "score": score,
        }
    
    def apply_fix(self, check_id):
        """Apply the fix for a specific check."""
        for check in self.CHECKS:
            if check["id"] == check_id and check.get("fix_cmd"):
                try:
                    output = run_command(check["fix_cmd"], root=True)
                    return True, f"Fix applied: {output}"
                except Exception as e:
                    return False, f"Failed to apply fix: {e}"
        
        return False, "No automated fix available for this check"
