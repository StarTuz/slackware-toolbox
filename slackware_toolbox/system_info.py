import os
import glob
import time
import shutil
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

# --- Real-time Metrics ---

def get_cpu_usage():
    """Returns CPU usage percentage by parsing /proc/stat."""
    try:
        with open('/proc/stat', 'r') as f:
            line = f.readline()
        parts = line.split()
        if not parts or parts[0] != 'cpu':
            return 0.0
        
        # CPU times: user, nice, system, idle, iowait, irq, softirq, steal, guest, guest_nice
        idle = float(parts[4]) + float(parts[5])
        non_idle = float(parts[1]) + float(parts[2]) + float(parts[3]) + float(parts[6]) + float(parts[7]) + float(parts[8])
        total = idle + non_idle
        
        # We need a delta to get a meaningful percentage
        # For simplicity in a GUI, we might want to cache the last value or use a small sleep
        # However, for a 2s refresh loop, the GUI will call this repeatedly.
        # Let's use a quick 0.1s delta if possible, or just return raw and calculate in GUI.
        # Actually, let's keep a static state for the delta.
        return (idle, total)
    except:
        return (0, 0)

def get_mem_info():
    """Returns (Total, Used, Free) memory in MB."""
    try:
        mem = {}
        with open('/proc/meminfo', 'r') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    key = parts[0].rstrip(':')
                    val = int(parts[1])
                    mem[key] = val
        
        total = mem.get('MemTotal', 0) // 1024
        free = mem.get('MemFree', 0) // 1024
        buffers = mem.get('Buffers', 0) // 1024
        cached = mem.get('Cached', 0) // 1024
        available = mem.get('MemAvailable', total * 1024) // 1024 # Available is better than Free
        
        used = total - available
        percent = (used / total * 100) if total > 0 else 0
        
        return {
            "total": total,
            "used": used,
            "free": available,
            "percent": percent
        }
    except:
        return {"total": 0, "used": 0, "free": 0, "percent": 0}

def get_disk_info(path="/"):
    """Returns disk usage for the given path."""
    try:
        usage = shutil.disk_usage(path)
        total = usage.total // (1024**3) # GB
        used = usage.used // (1024**3)   # GB
        free = usage.free // (1024**3)   # GB
        percent = (usage.used / usage.total * 100) if usage.total > 0 else 0
        
        return {
            "total": total,
            "used": used,
            "free": free,
            "percent": percent
        }
    except:
        return {"total": 0, "used": 0, "free": 0, "percent": 0}

def get_uptime_info():
    """Returns formatted uptime string."""
    try:
        with open('/proc/uptime', 'r') as f:
            uptime_seconds = float(f.readline().split()[0])
        
        days = int(uptime_seconds // (24 * 3600))
        uptime_seconds %= (24 * 3600)
        hours = int(uptime_seconds // 3600)
        uptime_seconds %= 3600
        minutes = int(uptime_seconds // 60)
        
        parts = []
        if days > 0: parts.append(f"{days}d")
        if hours > 0: parts.append(f"{hours}h")
        parts.append(f"{minutes}m")
        
        return " ".join(parts)
    except:
        return "Unknown"

def get_load_avg():
    """Returns load averages as a string."""
    try:
        load = os.getloadavg()
        return f"{load[0]:.2f}, {load[1]:.2f}, {load[2]:.2f}"
    except:
        return "0.00, 0.00, 0.00"
