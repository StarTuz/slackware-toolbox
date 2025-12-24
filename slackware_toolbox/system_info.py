import os
import glob
from .utils import run_command

def get_slackware_version():
    try:
        with open('/etc/slackware-version', 'r') as f:
            return f.read().strip()
    except FileNotFoundError:
        return "Unknown (Not Slackware?)"

def get_kernel_version():
    return run_command("uname -r")

def get_hostname():
    return run_command("hostname")

def get_last_update_time():
    """
    Gets the modification time of the most recent file in /var/log/packages
    """
    packages_dir = '/var/log/packages'
    if not os.path.exists(packages_dir):
        return "Unknown"
    
    try:
        # standard slackpkg puts package logs here
        list_of_files = glob.glob(os.path.join(packages_dir, '*'))
        if not list_of_files:
            return "No packages found"
        
        latest_file = max(list_of_files, key=os.path.getctime)
        # format timestamp
        from datetime import datetime
        timestamp = os.path.getctime(latest_file)
        return datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')
    except Exception as e:
        return f"Error: {str(e)}"
