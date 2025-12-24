"""
AI Assistant - Local LLM integration via Ollama for system-aware analysis.
"""
import json
import urllib.request
import urllib.error
import threading
import os
import subprocess
from .utils import run_command

class AIAssistant:
    """Handles communication with local Ollama instance."""
    
    def __init__(self, base_url="http://localhost:11434"):
        self.base_url = base_url
        self.timeout = 10
        self.script_path = os.path.join(os.path.dirname(__file__), 'data', 'scripts', 'install_ollama.sh')
        
    def install_ollama(self):
        """Execute the bundled installation script with root privileges."""
        if not os.path.exists(self.script_path):
            return False, f"Installer script not found at {self.script_path}"
            
        try:
            # We use run_command(root=True) which handles pkexec/sudo
            # We need to make sure the script is executable first (it should be, but just in case)
            os.chmod(self.script_path, 0o755)
            output = run_command(f"sh {self.script_path}", root=True)
            return True, output
        except Exception as e:
            return False, str(e)

    def check_ollama(self):
        """Check if Ollama is running."""
        try:
            with urllib.request.urlopen(f"{self.base_url}/api/tags", timeout=2) as response:
                return response.getcode() == 200
        except:
            return False
            
    def get_available_models(self):
        """Fetch list of pulled models from Ollama."""
        try:
            with urllib.request.urlopen(f"{self.base_url}/api/tags", timeout=2) as response:
                if response.getcode() == 200:
                    data = json.loads(response.read().decode())
                    return [model['name'] for model in data.get('models', [])]
        except:
            pass
        return []

    def generate_chat_response(self, model, messages, stream=False):
        """
        Send chat messages to Ollama.
        messages: list of {"role": "user/assistant/system", "content": "text"}
        """
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": model,
            "messages": messages,
            "stream": stream
        }
        
        try:
            req = urllib.request.Request(
                url, 
                data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'},
                method='POST'
            )
            
            with urllib.request.urlopen(req, timeout=120) as response:
                if response.getcode() == 200:
                    if stream:
                        return response # Return handles for streaming if needed
                    else:
                        result = json.loads(response.read().decode())
                        return result.get('message', {}).get('content', "No response content.")
        except urllib.error.URLError as e:
            return f"Connection Error: {str(e)}"
        except Exception as e:
            return f"Error: {str(e)}"
            
    def get_system_context_prompt(self, system_info, security_data):
        """Formats system state into a concise context for the LLM."""
        context = "You are a Slackware Linux Security Expert Assistant. Here is the current system state:\n\n"
        
        # OS Info
        context += f"OS: {system_info.get('version', 'Unknown')}\n"
        context += f"Kernel: {system_info.get('kernel', 'Unknown')}\n"
        context += f"Hostname: {system_info.get('hostname', 'Unknown')}\n\n"
        
        # Security Info
        context += "SERVICE SCAN RESULTS:\n"
        services = security_data.get('services', [])
        if not services:
            context += "- No listening services detected.\n"
        for s in services:
            risk = s.get('risk', 'unknown').upper()
            context += f"- Port {s.get('port')} ({s.get('service_name')}): Risk {risk}, Process: {s.get('process')}, Visibility: {'External' if s.get('is_external') else 'Local'}\n"
        
        context += f"\nFIREWALL STATUS: {security_data.get('firewall_status', 'Unknown')}\n"
        
        # Audit Info
        context += "\nAUDIT FINDINGS (CIS Benchmarks):\n"
        audit = security_data.get('audit_results', [])
        failed = [a for a in audit if not a.get('passed')]
        if not failed:
            context += "- All checks passed or not yet run.\n"
        else:
            for f in failed[:10]: # Limit to first 10 for tokens
                context += f"- FAILED: {f.get('title')} (Severity: {f.get('severity')})\n"
            if len(failed) > 10:
                context += f"- ... and {len(failed)-10} more failures.\n"
                
        context += "\nInstructions: Provide brief, actionable security recommendations based on this context. Be Slackware-specific where applicable (e.g., mention /etc/rc.d/ scripts or slackpkg)."
        return context
