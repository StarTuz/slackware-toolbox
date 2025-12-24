import os
import tempfile
import re
from .utils import run_command

class ConfigManager:
    def __init__(self):
        self.sudoers_file = "/etc/sudoers"
        self.slackpkgplus_conf = "/etc/slackpkg/slackpkgplus.conf"
        self.mirrors_file = "/etc/slackpkg/mirrors"
    
    # --- Mirror Logic ---
    def get_mirrors(self):
        """
        Returns a dict with:
          'all': list of all mirror URLs (commented or not)
          'active': the currently uncommented (active) mirror URL or None
        """
        all_mirrors = []
        active_mirror = None
        try:
            content = run_command(f"cat {self.mirrors_file}")
            for line in content.splitlines():
                stripped = line.strip()
                # Skip empty lines and section headers like "#----"
                if not stripped or stripped.startswith("#--"):
                    continue
                
                # Check if line contains a URL (http://, https://, ftp://)
                # First, get the actual content after any # comment char
                is_commented = stripped.startswith("#")
                clean_line = stripped.lstrip("#").strip()
                
                # Check if it's a valid URL
                if clean_line.startswith(("http://", "https://", "ftp://")):
                    if clean_line not in all_mirrors:
                        all_mirrors.append(clean_line)
                    if not is_commented:
                        active_mirror = clean_line
        except:
            pass
        return {'all': all_mirrors, 'active': active_mirror}
    
    def set_active_mirror(self, new_mirror):
        """
        Sets the active mirror by uncommenting it and commenting out others.
        """
        try:
            content = run_command(f"cat {self.mirrors_file}")
        except:
            return False
        
        new_lines = []
        for line in content.splitlines():
            stripped = line.strip()
            # Check if this is a URL line
            if "://" in stripped:
                is_commented = stripped.startswith("#")
                # Get the actual URL
                url = stripped.lstrip("#").strip()
                
                if url == new_mirror:
                    # This should be uncommented (active)
                    new_lines.append(url)
                else:
                    # This should be commented
                    if is_commented:
                        new_lines.append(line)  # Keep as-is
                    else:
                        new_lines.append("# " + line)  # Comment it out
            else:
                new_lines.append(line)
        
        # Write back
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp.write("\n".join(new_lines) + "\n")
            tmp_path = tmp.name
        
        run_command(f"cp {tmp_path} {self.mirrors_file}", root=True)
        run_command(f"rm {tmp_path}")
        return True
    
    # --- Sudo Logic ---
    def check_sudo_status(self, user):
        """
        Checks if the user has sudo access (is in wheel group) 
        and if the wheel group is enabled in sudoers.
        """
        groups = run_command(f"groups {user}")
        in_wheel = "wheel" in groups
        
        wheel_enabled = False
        try:
            content = run_command(f"cat {self.sudoers_file}")
            for line in content.splitlines():
                clean_line = line.strip()
                if clean_line.startswith("%wheel") and "ALL=(ALL)" in clean_line and not clean_line.startswith("#"):
                    wheel_enabled = True
                    break
        except:
             pass

        return in_wheel and wheel_enabled

    def enable_sudo_user(self, user):
        run_command(f"usermod -aG wheel {user}", root=True)
        cmd = r"sed -i 's/^# %wheel ALL=(ALL) ALL/%wheel ALL=(ALL) ALL/' /etc/sudoers"
        run_command(cmd, root=True)

    def apply_sudo_config(self, profile):
        timeout = profile.get('timeout', 5)
        pwfeedback = profile.get('pwfeedback', False)
        insults = profile.get('insults', False)
        
        options = [f"timestamp_timeout={timeout}"]
        if pwfeedback:
            options.append("pwfeedback")
        else:
            options.append("!pwfeedback")
        if insults:
            options.append("insults")
        else:
            options.append("!insults")
            
        defaults_line = f"Defaults {', '.join(options)}"
        drop_in_file = "/etc/sudoers.d/slackware_toolbox"
        
        run_command("mkdir -p /etc/sudoers.d", root=True)
        cmd = f"echo '{defaults_line}' | tee {drop_in_file}"
        run_command(cmd, root=True)
        run_command(f"chmod 0440 {drop_in_file}", root=True)
        return True

    def clean_package_cache(self):
        return run_command("rm -rf /var/slackpkg/packages/*", root=True)

    # --- Slackpkg+ Logic ---

    def get_slackpkgplus_config(self):
        """
        Parses slackpkgplus.conf and returns a dict of key values.
        """
        config = {}
        try:
            content = run_command(f"cat {self.slackpkgplus_conf}")
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # Handle cases like VAR=val or VAR="val" or VAR=( val )
                # We split by only the first =
                if "=" in line:
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip()
                    # Strip quotes if present
                    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                        val = val[1:-1]
                    config[key] = val
        except Exception as e:
            # print(f"DEBUG: Error reading config: {e}") 
            return {}
        return config

    def get_active_repos(self):
        """
        Returns a list of active repositories from REPOPLUS.
        """
        config = self.get_slackpkgplus_config()
        repo_plus = config.get("REPOPLUS", "")
        # Remove parens and split
        repo_plus = repo_plus.replace("(", "").replace(")", "")
        return repo_plus.split()

    def get_available_repos(self):
        """
        Returns a dict with:
          'all': list of all defined repos (commented or not)
          'enabled': list of uncommented (active) repos
        Parses lines like: MIRRORPLUS['reponame']=url or #MIRRORPLUS['reponame']=url
        """
        all_repos = []
        enabled_repos = []
        try:
            content = run_command(f"cat {self.slackpkgplus_conf}")
            for line in content.splitlines():
                original_line = line
                line = line.strip()
                # Check if it's a MIRRORPLUS line (commented or not)
                if "MIRRORPLUS[" in line:
                    is_commented = line.startswith("#")
                    # Extract repo name between [ and ]
                    start = line.find("[") + 1
                    end = line.find("]")
                    if start > 0 and end > start:
                        repo_name = line[start:end].strip("'\"")
                        if repo_name not in all_repos:
                            all_repos.append(repo_name)
                        if not is_commented and repo_name not in enabled_repos:
                            enabled_repos.append(repo_name)
        except:
            pass
        return {'all': all_repos, 'enabled': enabled_repos}

    def toggle_repo(self, repo_name, enable=True):
        """
        Toggles a repository by commenting/uncommenting its MIRRORPLUS line.
        enable=True: uncomment, enable=False: comment out
        """
        try:
            content = run_command(f"cat {self.slackpkgplus_conf}", root=True)
        except:
            return False

        new_lines = []
        found = False
        for line in content.splitlines():
            stripped = line.strip()
            # Check if this line contains the MIRRORPLUS for this repo
            if f"MIRRORPLUS['{repo_name}']" in line or f'MIRRORPLUS["{repo_name}"]' in line:
                found = True
                is_commented = stripped.startswith("#")
                
                if enable and is_commented:
                    # Uncomment: remove leading # and any space after
                    new_line = line.lstrip("#").lstrip()
                    new_lines.append(new_line)
                elif not enable and not is_commented:
                    # Comment out: add # at the beginning
                    new_lines.append("#" + line)
                else:
                    # Already in desired state
                    new_lines.append(line)
            else:
                new_lines.append(line)
        
        if not found:
            return False  # Repo not defined in config
        
        # Write back
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp.write("\n".join(new_lines) + "\n")
            tmp_path = tmp.name
        
        run_command(f"cp {tmp_path} {self.slackpkgplus_conf}", root=True)
        run_command(f"rm {tmp_path}")
        return True

    def update_config_key(self, key, value):
        """
        Updates a simple Key=Value config (like ALLOW32BIT=on).
        """
        try:
            content = run_command(f"cat {self.slackpkgplus_conf}")
        except:
            return False
            
        new_lines = []
        found = False
        for line in content.splitlines():
            if line.strip().startswith(f"{key}="):
                new_lines.append(f"{key}={value}")
                found = True
            else:
                new_lines.append(line)
        
        if not found:
            # Append if not found? usually slackpkgplus.conf has them commented out or present.
            # If commented out, we missed it above because of startswith.
            # Let's just append for now if completely missing
            new_lines.append(f"{key}={value}")

        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp.write("\n".join(new_lines) + "\n")
            tmp_path = tmp.name
        
        run_command(f"cp {tmp_path} {self.slackpkgplus_conf}", root=True)
        run_command(f"rm {tmp_path}")
        return True

    def update_gpg(self):
        return run_command("slackpkg update gpg", root=True)
    
    def update_pkg_list(self):
        return run_command("slackpkg update", root=True)
