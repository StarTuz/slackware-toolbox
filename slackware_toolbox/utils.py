import subprocess
import os
import shutil

# Cache for privilege check
_is_root = None
_has_pkexec = None
_has_sudo = None


def is_root():
    """Check if currently running as root."""
    global _is_root
    if _is_root is None:
        _is_root = os.geteuid() == 0
    return _is_root


def has_pkexec():
    """Check if pkexec is available."""
    global _has_pkexec
    if _has_pkexec is None:
        _has_pkexec = shutil.which("pkexec") is not None
    return _has_pkexec


def has_sudo():
    """Check if sudo is available."""
    global _has_sudo
    if _has_sudo is None:
        _has_sudo = shutil.which("sudo") is not None
    return _has_sudo


def run_command(command, root=False):
    """
    Executes a shell command and returns the output.
    
    If root is True and not running as root:
    - Uses pkexec (graphical sudo prompt) if available
    - Falls back to sudo if pkexec not available
    - Raises PermissionError if neither works
    
    Security Notes:
    - pkexec provides a graphical authentication dialog
    - No passwords are cached or stored by this function
    - Each privileged operation triggers a prompt (unless cached by polkit/sudo)
    """
    actual_command = command
    
    if root and not is_root():
        if has_pkexec():
            # pkexec provides a graphical sudo prompt
            # We need to use /bin/sh -c to handle complex commands
            actual_command = f'pkexec /bin/sh -c "{command}"'
        elif has_sudo():
            # Fallback to sudo (may require terminal or -A for askpass)
            actual_command = f'sudo /bin/sh -c "{command}"'
        else:
            raise PermissionError(
                "Root privileges required but neither pkexec nor sudo is available. "
                "Please run the application as root or install PolicyKit."
            )
    
    try:
        result = subprocess.run(
            actual_command, 
            shell=True, 
            check=True, 
            stdout=subprocess.PIPE, 
            stderr=subprocess.PIPE,
            text=True
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        # If pkexec was cancelled by user
        if "dismissed" in str(e.stderr).lower() or e.returncode == 126:
            raise PermissionError("Authentication was cancelled by user.")
        return f"Error: {e.stderr}"
    except Exception as e:
        return f"Execution failed: {str(e)}"


def run_command_with_status(command, root=False):
    """
    Like run_command but returns (success, output) tuple.
    Useful for checking if a command succeeded.
    """
    try:
        output = run_command(command, root=root)
        if output.startswith("Error:"):
            return False, output
        return True, output
    except PermissionError as e:
        return False, str(e)
    except Exception as e:
        return False, str(e)


def check_root_available():
    """
    Check if we can obtain root privileges.
    Returns (can_get_root, method, message)
    """
    if is_root():
        return True, "running_as_root", "Running as root"
    
    if has_pkexec():
        return True, "pkexec", "Will use PolicyKit (graphical prompt) for privileged operations"
    
    if has_sudo():
        # Check if user has passwordless sudo or is in sudoers
        try:
            result = subprocess.run(
                "sudo -n true",
                shell=True,
                capture_output=True,
                timeout=2
            )
            if result.returncode == 0:
                return True, "sudo_nopasswd", "Using passwordless sudo"
            else:
                return True, "sudo", "Will use sudo for privileged operations (may require password)"
        except:
            return True, "sudo", "Will use sudo for privileged operations"
    
    return False, None, "Cannot obtain root privileges. Please run as root or install PolicyKit."
