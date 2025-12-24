import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from . import system_info as sysinfo
from .config_manager import ConfigManager
from .utils import check_root_available, is_root
from .ai_assistant import AIAssistant

class SlackwareToolboxApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Slackware Toolbox")
        self.root.geometry("900x700")

        # Configure style
        self.style = ttk.Style()
        self.style.theme_use('clam') # Usually available and looks okay-ish on Linux

        # Check privilege status
        self.can_get_root, self.root_method, self.root_message = check_root_available()
        
        # Status bar at bottom
        self.status_frame = ttk.Frame(root)
        self.status_frame.pack(side='bottom', fill='x')
        
        # Privilege indicator
        priv_icon = "🔓" if is_root() else ("🔐" if self.can_get_root else "⛔")
        priv_text = "Running as root" if is_root() else self.root_message
        self.lbl_privilege = ttk.Label(self.status_frame, text=f"{priv_icon} {priv_text}")
        self.lbl_privilege.pack(side='left', padx=10, pady=2)

        # Dashboard State
        self.last_cpu_times = (0.0, 0.0)
        
        # AI Assistant State
        self.ai_assistant = AIAssistant()
        self.chat_history = []
        
        # Notebook (Tabs)
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(expand=True, fill='both', padx=10, pady=10)

        # Tab 1: Dashboard
        self.dashboard_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.dashboard_frame, text='Dashboard')
        self.setup_dashboard()

        # Tab 2: Housekeeping
        self.housekeeping_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.housekeeping_frame, text='Housekeeping')
        self.setup_housekeeping()

        # Tab 3: Slack Package
        self.repos_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.repos_frame, text='Slack Package')
        self.setup_repositories()

        # Tab 4: Security
        self.security_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.security_frame, text='Security')
        self.setup_security()

        # Tab 5: Security Audit
        self.audit_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.audit_frame, text='Audit')
        self.setup_audit()

        # Tab 6: AI Assistant
        self.ai_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.ai_frame, text='AI Assistant')
        self.setup_ai_assistant()

    def setup_repositories(self):
        # Refresh config first
        self.config_mgr = ConfigManager() # Re-init to be safe or add reload method
        
        # --- Repositories List ---
        repo_frame = ttk.LabelFrame(self.repos_frame, text="Third-Party Repositories (Slackpkg+)", padding=10)
        repo_frame.pack(fill='x', padx=10, pady=10)
        
        self.repo_vars = {}
        
        # Dynamically get all repos and which are enabled
        try:
            repo_info = self.config_mgr.get_available_repos()
            all_repos = repo_info.get('all', [])
            enabled_repos = repo_info.get('enabled', [])
        except:
            all_repos = []
            enabled_repos = []
        
        # Grid layout for toggles
        for i, repo in enumerate(all_repos):
            var = tk.BooleanVar(value=(repo in enabled_repos))
            self.repo_vars[repo] = var
            chk = ttk.Checkbutton(repo_frame, text=repo, variable=var, 
                                  command=lambda r=repo, v=var: self.toggle_repo(r, v))
            chk.grid(row=i//3, column=i%3, sticky='w', padx=10, pady=5)
            
        # --- Advanced Options ---
        adv_frame = ttk.LabelFrame(self.repos_frame, text="Advanced Configuration", padding=10)
        adv_frame.pack(fill='x', padx=10, pady=10)
        
        # 32-bit Support
        slplus_conf = self.config_mgr.get_slackpkgplus_config()
        self.var_32bit = tk.BooleanVar(value=(slplus_conf.get("ALLOW32BIT") == "on"))
        ttk.Checkbutton(adv_frame, text="Enable 32-bit Support (ALLOW32BIT)", variable=self.var_32bit,
                        command=self.toggle_32bit).grid(row=0, column=0, sticky='w', padx=10)
        
        # Greylist
        self.var_greylist = tk.BooleanVar(value=(slplus_conf.get("GREYLIST") == "on"))
        ttk.Checkbutton(adv_frame, text="Enable Greylisting", variable=self.var_greylist,
                        command=self.toggle_greylist).grid(row=0, column=1, sticky='w', padx=10)

        # --- Mirror Selection ---
        mirror_frame = ttk.LabelFrame(self.repos_frame, text="Slackware Mirror", padding=10)
        mirror_frame.pack(fill='x', padx=10, pady=10)
        
        try:
            mirror_info = self.config_mgr.get_mirrors()
            all_mirrors = mirror_info.get('all', [])
            self.active_mirror = mirror_info.get('active', '')
        except:
            all_mirrors = []
            self.active_mirror = ''
        
        ttk.Label(mirror_frame, text="Select Mirror:").grid(row=0, column=0, sticky='w', padx=5)
        self.mirror_var = tk.StringVar(value=self.active_mirror if self.active_mirror else "(none)")
        self.mirror_combo = ttk.Combobox(mirror_frame, textvariable=self.mirror_var, 
                                         values=all_mirrors, width=70, state='readonly')
        self.mirror_combo.grid(row=0, column=1, sticky='w', padx=5, pady=5)
        self.mirror_combo.bind('<<ComboboxSelected>>', self.on_mirror_changed)
        
        ttk.Button(mirror_frame, text="Apply Mirror", command=self.apply_mirror).grid(row=1, column=1, sticky='w', padx=5, pady=5)

        # Actions
        action_frame = ttk.Frame(self.repos_frame)
        action_frame.pack(fill='x', pady=10, padx=10)
        
        ttk.Button(action_frame, text="Refetch Config", command=self.refresh_repositories).pack(side='left', padx=5)
        ttk.Button(action_frame, text="Update GPG Keys", command=self.update_gpg).pack(side='left', padx=5)
        ttk.Button(action_frame, text="Update Package List", command=self.update_pkg_list).pack(side='left', padx=5)

    def refresh_repositories(self):
        # Simply destroy children and rebuild setup
        for widget in self.repos_frame.winfo_children():
            widget.destroy()
        self.setup_repositories()

    def on_mirror_changed(self, event=None):
        """Called when mirror selection changes - just visual feedback"""
        new_mirror = self.mirror_var.get()
        old_mirror = self.active_mirror
        
        # Check for current/non-current mismatch
        if old_mirror and new_mirror:
            old_is_current = "current" in old_mirror and "-15.0" not in old_mirror
            new_is_current = "current" in new_mirror and "-15.0" not in new_mirror
            
            if old_is_current and not new_is_current:
                messagebox.showwarning("Warning", 
                    "You are switching from Slackware-CURRENT to a STABLE version.\n"
                    "This may cause package version conflicts!")
            elif not old_is_current and new_is_current:
                messagebox.showwarning("Warning", 
                    "You are switching from a STABLE version to Slackware-CURRENT.\n"
                    "This is a major upgrade and may cause system instability!")

    def apply_mirror(self):
        """Apply the selected mirror"""
        new_mirror = self.mirror_var.get()
        if not new_mirror or new_mirror == "(none)":
            messagebox.showerror("Error", "No mirror selected")
            return
        
        # Check for version change warning
        old_mirror = self.active_mirror
        if old_mirror and new_mirror != old_mirror:
            old_is_current = "current" in old_mirror and "-15.0" not in old_mirror
            new_is_current = "current" in new_mirror and "-15.0" not in new_mirror
            
            if old_is_current != new_is_current:
                if not messagebox.askyesno("Confirm Version Change", 
                    "You are changing Slackware versions (current ↔ stable).\n"
                    "This requires careful management.\n\nProceed?"):
                    self.mirror_var.set(old_mirror)
                    return
        
        success = self.config_mgr.set_active_mirror(new_mirror)
        if success:
            self.active_mirror = new_mirror
            messagebox.showinfo("Success", f"Mirror changed to:\n{new_mirror}")
        else:
            messagebox.showerror("Error", "Failed to update mirror")

    def toggle_repo(self, repo, var):
        enable = var.get()
        success = self.config_mgr.toggle_repo(repo, enable)
        if not success:
            messagebox.showerror("Error", f"Failed to toggle {repo}")
            var.set(not enable) # Reset

    def toggle_32bit(self):
        val = "on" if self.var_32bit.get() else "off"
        self.config_mgr.update_config_key("ALLOW32BIT", val)

    def toggle_greylist(self):
        val = "on" if self.var_greylist.get() else "off"
        self.config_mgr.update_config_key("GREYLIST", val)

    def update_gpg(self):
        msg = self.config_mgr.update_gpg()
        messagebox.showinfo("Result", f"GPG Update:\n{msg}")

    def update_pkg_list(self):
        msg = self.config_mgr.update_pkg_list()
        messagebox.showinfo("Result", f"Package Update:\n{msg}")
    
    def setup_housekeeping(self):
        self.config_mgr = ConfigManager()
        
        # --- Sudo Section ---
        sudo_frame = ttk.LabelFrame(self.housekeeping_frame, text="Sudo Configuration", padding=10)
        sudo_frame.pack(fill='x', padx=10, pady=10)
        
        # Profiles
        ttk.Label(sudo_frame, text="Quick Profiles:").pack(anchor='w')
        btn_frame = ttk.Frame(sudo_frame)
        btn_frame.pack(fill='x', pady=5)
        
        ttk.Button(btn_frame, text="Standard (Ubuntu-style)", command=lambda: self.apply_profile("standard")).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Strict (Fedora-style)", command=lambda: self.apply_profile("strict")).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Paranoid", command=lambda: self.apply_profile("paranoid")).pack(side='left', padx=5)

        # Granular Config
        settings_frame = ttk.Frame(sudo_frame)
        settings_frame.pack(fill='x', pady=10)
        
        self.var_pwfeedback = tk.BooleanVar()
        self.chk_pwfeedback = ttk.Checkbutton(settings_frame, text="Show Asterisks (pwfeedback)", variable=self.var_pwfeedback)
        self.chk_pwfeedback.grid(row=0, column=0, sticky='w', padx=5)
        
        self.var_insults = tk.BooleanVar()
        self.chk_insults = ttk.Checkbutton(settings_frame, text="Sudo Insults", variable=self.var_insults)
        self.chk_insults.grid(row=0, column=1, sticky='w', padx=5)
        
        ttk.Label(settings_frame, text="Timeout (min):").grid(row=1, column=0, sticky='w', padx=5, pady=5)
        self.var_timeout = tk.IntVar(value=5)
        self.spin_timeout = ttk.Spinbox(settings_frame, from_=-1, to=60, textvariable=self.var_timeout, width=5)
        self.spin_timeout.grid(row=1, column=1, sticky='w', pady=5)

        # Actions
        action_frame = ttk.Frame(sudo_frame)
        action_frame.pack(fill='x', pady=5)
        ttk.Button(action_frame, text="Apply Custom Settings", command=self.apply_custom_sudo).pack(side='left', padx=5)
        
        # User Access
        self.btn_enable_sudo = ttk.Button(action_frame, text="Enable Sudo for Current User", command=self.enable_sudo_user)
        self.btn_enable_sudo.pack(side='right', padx=5)

        # --- Cleaning Section ---
        clean_frame = ttk.LabelFrame(self.housekeeping_frame, text="System Cleaning", padding=10)
        clean_frame.pack(fill='x', padx=10, pady=10)
        ttk.Button(clean_frame, text="Clean Package Cache", command=self.clean_cache).pack(anchor='w')

    def apply_profile(self, profile_name):
        configs = {
            "standard": {"timeout": 15, "pwfeedback": True, "insults": False},
            "strict": {"timeout": 5, "pwfeedback": False, "insults": False},
            "paranoid": {"timeout": 0, "pwfeedback": False, "insults": False}
        }
        cfg = configs.get(profile_name)
        if cfg:
            # Update UI to match
            self.var_timeout.set(cfg['timeout'])
            self.var_pwfeedback.set(cfg['pwfeedback'])
            self.var_insults.set(cfg['insults'])
            # Apply
            self.apply_custom_sudo()

    def apply_custom_sudo(self):
        profile = {
            "timeout": self.var_timeout.get(),
            "pwfeedback": self.var_pwfeedback.get(),
            "insults": self.var_insults.get()
        }
        if self.config_mgr.apply_sudo_config(profile):
            messagebox.showinfo("Success", "Sudo configuration applied!")
        else:
            messagebox.showerror("Error", "Failed to apply sudo configuration.")

    def enable_sudo_user(self):
        import os
        user = os.environ.get('USER')
        if not user or user == 'root':
            messagebox.showwarning("Warning", "Cannot enable for root or unknown user.")
            return
        
        self.config_mgr.enable_sudo_user(user)
        messagebox.showinfo("Success", f"Sudo enabled for user: {user}. Please re-login.")

    def clean_cache(self):
        if messagebox.askyesno("Confirm", "Delete all downloaded packages in /var/slackpkg/packages?"):
            self.config_mgr.clean_package_cache()
            messagebox.showinfo("Done", "Package cache cleaned.")

    def setup_dashboard(self):
        # Frame for info
        info_frame = ttk.LabelFrame(self.dashboard_frame, text="System Information", padding=(20, 10))
        info_frame.pack(fill='x', padx=20, pady=20)

        # Grid layout for info
        ttk.Label(info_frame, text="Hostname:", font=('Helvetica', 10, 'bold')).grid(row=0, column=0, sticky='w', pady=5)
        self.lbl_hostname = ttk.Label(info_frame, text="Loading...")
        self.lbl_hostname.grid(row=0, column=1, sticky='w', pady=5)

        ttk.Label(info_frame, text="Slackware Version:", font=('Helvetica', 10, 'bold')).grid(row=1, column=0, sticky='w', pady=5)
        self.lbl_version = ttk.Label(info_frame, text="Loading...")
        self.lbl_version.grid(row=1, column=1, sticky='w', pady=5)

        ttk.Label(info_frame, text="Kernel Version:", font=('Helvetica', 10, 'bold')).grid(row=2, column=0, sticky='w', pady=5)
        self.lbl_kernel = ttk.Label(info_frame, text="Loading...")
        self.lbl_kernel.grid(row=2, column=1, sticky='w', pady=5)

        ttk.Label(info_frame, text="Last Update:", font=('Helvetica', 10, 'bold')).grid(row=3, column=0, sticky='w', pady=5)
        self.lbl_update = ttk.Label(info_frame, text="Loading...")
        self.lbl_update.grid(row=3, column=1, sticky='w', pady=5)

        # --- Resources Section ---
        res_frame = ttk.LabelFrame(self.dashboard_frame, text="System Resources", padding=(20, 10))
        res_frame.pack(fill='x', padx=20, pady=10)
        
        # CPU
        ttk.Label(res_frame, text="CPU Usage:", font=('Helvetica', 10, 'bold')).grid(row=0, column=0, sticky='w', pady=5)
        self.cpu_bar = ttk.Progressbar(res_frame, length=300, mode='determinate')
        self.cpu_bar.grid(row=0, column=1, padx=10, pady=5)
        self.lbl_cpu = ttk.Label(res_frame, text="0%")
        self.lbl_cpu.grid(row=0, column=2, sticky='w')
        
        # Memory
        ttk.Label(res_frame, text="Memory Usage:", font=('Helvetica', 10, 'bold')).grid(row=1, column=0, sticky='w', pady=5)
        self.mem_bar = ttk.Progressbar(res_frame, length=300, mode='determinate')
        self.mem_bar.grid(row=1, column=1, padx=10, pady=5)
        self.lbl_mem = ttk.Label(res_frame, text="0/0 MB")
        self.lbl_mem.grid(row=1, column=2, sticky='w')
        
        # Disk
        ttk.Label(res_frame, text="Disk Usage (/):", font=('Helvetica', 10, 'bold')).grid(row=2, column=0, sticky='w', pady=5)
        self.disk_bar = ttk.Progressbar(res_frame, length=300, mode='determinate')
        self.disk_bar.grid(row=2, column=1, padx=10, pady=5)
        self.lbl_disk = ttk.Label(res_frame, text="0/0 GB")
        self.lbl_disk.grid(row=2, column=2, sticky='w')
        
        # Uptime & Load
        extra_frame = ttk.Frame(res_frame)
        extra_frame.grid(row=3, column=0, columnspan=3, sticky='w', pady=10)
        
        ttk.Label(extra_frame, text="Uptime:", font=('Helvetica', 10, 'bold')).pack(side='left', padx=(0, 5))
        self.lbl_uptime = ttk.Label(extra_frame, text="...")
        self.lbl_uptime.pack(side='left', padx=(0, 20))
        
        ttk.Label(extra_frame, text="Load Average:", font=('Helvetica', 10, 'bold')).pack(side='left', padx=(0, 5))
        self.lbl_load = ttk.Label(extra_frame, text="...")
        self.lbl_load.pack(side='left')

        # Refresh Button
        ttk.Button(self.dashboard_frame, text="Refresh Static Info", command=self.refresh_dashboard).pack(pady=10)
        
        # Initial Load
        self.refresh_dashboard()
        self.update_realtime_metrics() # Start the real-time loop

    def refresh_dashboard(self):
        self.lbl_hostname.config(text=sysinfo.get_hostname())
        self.lbl_version.config(text=sysinfo.get_slackware_version())
        self.lbl_kernel.config(text=sysinfo.get_kernel_version())
        self.lbl_update.config(text=sysinfo.get_last_update_time())

    def update_realtime_metrics(self):
        """Updates CPU, Memory, Disk, Uptime every 2 seconds."""
        # CPU
        idle, total = sysinfo.get_cpu_usage()
        last_idle, last_total = self.last_cpu_times
        
        if last_total > 0:
            diff_total = total - last_total
            diff_idle = idle - last_idle
            if diff_total > 0:
                cpu_usage = 100 * (diff_total - diff_idle) / diff_total
                self.cpu_bar['value'] = cpu_usage
                self.lbl_cpu.config(text=f"{cpu_usage:.1f}%")
        
        self.last_cpu_times = (idle, total)
        
        # Memory
        mem = sysinfo.get_mem_info()
        self.mem_bar['value'] = mem['percent']
        self.lbl_mem.config(text=f"{mem['used']} / {mem['total']} MB ({mem['percent']:.1f}%)")
        
        # Disk
        disk = sysinfo.get_disk_info()
        self.disk_bar['value'] = disk['percent']
        self.lbl_disk.config(text=f"{disk['used']} / {disk['total']} GB ({disk['percent']:.1f}%)")
        
        # Uptime & Load
        self.lbl_uptime.config(text=sysinfo.get_uptime_info())
        self.lbl_load.config(text=sysinfo.get_load_avg())
        
        # Schedule next update
        self.root.after(2000, self.update_realtime_metrics)

    # ==================== SECURITY TAB ====================
    def setup_security(self):
        from .security import ServiceScanner, FirewallAnalyzer, FirewallManager
        
        self.svc_scanner = ServiceScanner()
        self.fw_analyzer = FirewallAnalyzer()
        self.fw_manager = FirewallManager()
        
        # --- Firewall Status Section ---
        fw_frame = ttk.LabelFrame(self.security_frame, text="Firewall Status", padding=10)
        fw_frame.pack(fill='x', padx=10, pady=5)
        
        self.lbl_fw_status = ttk.Label(fw_frame, text="Checking...", font=('Helvetica', 10))
        self.lbl_fw_status.pack(anchor='w')
        
        # --- Service Scanner Section ---
        svc_frame = ttk.LabelFrame(self.security_frame, text="Listening Services", padding=10)
        svc_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Treeview for services
        columns = ("Port", "Protocol", "Service", "Address", "Risk", "Process")
        self.svc_tree = ttk.Treeview(svc_frame, columns=columns, show='headings', height=8)
        
        for col in columns:
            self.svc_tree.heading(col, text=col)
            self.svc_tree.column(col, width=80 if col != "Address" else 120)
        
        self.svc_tree.pack(fill='both', expand=True, side='left')
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(svc_frame, orient='vertical', command=self.svc_tree.yview)
        scrollbar.pack(side='right', fill='y')
        self.svc_tree.configure(yscrollcommand=scrollbar.set)
        
        # Scan button
        ttk.Button(self.security_frame, text="Scan Services", command=self.scan_services).pack(pady=5)
        
        # --- Hardening Profiles Section ---
        profile_frame = ttk.LabelFrame(self.security_frame, text="Firewall Hardening Profiles", padding=10)
        profile_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(profile_frame, text="Select Profile:").grid(row=0, column=0, sticky='w', padx=5)
        
        self.profile_var = tk.StringVar(value="server")
        profiles = self.fw_manager.get_available_profiles()
        profile_names = [p["id"] for p in profiles]
        self.profile_combo = ttk.Combobox(profile_frame, textvariable=self.profile_var, 
                                          values=profile_names, state='readonly', width=20)
        self.profile_combo.grid(row=0, column=1, sticky='w', padx=5)
        self.profile_combo.bind('<<ComboboxSelected>>', self.on_profile_selected)
        
        # Profile description
        self.lbl_profile_desc = ttk.Label(profile_frame, text="", wraplength=500)
        self.lbl_profile_desc.grid(row=1, column=0, columnspan=4, sticky='w', padx=5, pady=5)
        
        # Buttons
        ttk.Button(profile_frame, text="Preview Rules", command=self.preview_firewall_rules).grid(row=0, column=2, padx=5)
        ttk.Button(profile_frame, text="Apply Profile", command=self.apply_firewall_profile).grid(row=0, column=3, padx=5)
        
        # Custom ports entry
        ttk.Label(profile_frame, text="Additional Ports (comma-separated):").grid(row=2, column=0, sticky='w', padx=5)
        self.entry_custom_ports = ttk.Entry(profile_frame, width=30)
        self.entry_custom_ports.grid(row=2, column=1, columnspan=2, sticky='w', padx=5, pady=5)
        
        # Initial load
        self.refresh_security()
    
    def refresh_security(self):
        """Refresh security tab data."""
        # Update firewall status
        status = self.fw_analyzer.get_status_summary()
        self.lbl_fw_status.config(text=f"Status: {status}")
        
        # Update profile description
        self.on_profile_selected()
        
        # Scan services
        self.scan_services()
    
    def scan_services(self):
        """Scan and display listening services."""
        # Clear existing items
        for item in self.svc_tree.get_children():
            self.svc_tree.delete(item)
        
        try:
            services = self.svc_scanner.scan()
            
            for svc in services:
                # Color-code by risk
                risk = svc["risk"]
                tag = f"risk_{risk}"
                
                self.svc_tree.insert("", "end", values=(
                    svc["port"],
                    svc["protocol"],
                    svc["service_name"],
                    svc["address"],
                    risk.upper(),
                    svc["process"],
                ), tags=(tag,))
            
            # Configure tag colors
            self.svc_tree.tag_configure("risk_critical", foreground="red")
            self.svc_tree.tag_configure("risk_high", foreground="orange")
            self.svc_tree.tag_configure("risk_medium", foreground="goldenrod")
            self.svc_tree.tag_configure("risk_low", foreground="green")
            self.svc_tree.tag_configure("risk_unknown", foreground="gray")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to scan services: {e}")
    
    def on_profile_selected(self, event=None):
        """Update profile description when selection changes."""
        profile_id = self.profile_var.get()
        profiles = self.fw_manager.get_available_profiles()
        
        for p in profiles:
            if p["id"] == profile_id:
                self.lbl_profile_desc.config(text=f"{p['description']}\n{p['notes']}")
                break
    
    def preview_firewall_rules(self):
        """Show preview of firewall rules that would be applied."""
        profile_id = self.profile_var.get()
        custom_ports = self._parse_custom_ports()
        
        try:
            rules = self.fw_manager.preview_profile(profile_id, custom_ports)
            
            # Show in a popup window
            preview_win = tk.Toplevel(self.root)
            preview_win.title(f"Firewall Rules Preview - {profile_id}")
            preview_win.geometry("700x500")
            
            text_widget = tk.Text(preview_win, wrap='none')
            text_widget.pack(fill='both', expand=True, padx=10, pady=10)
            text_widget.insert('1.0', rules)
            text_widget.config(state='disabled')
            
            # Scrollbars
            scrollbar_y = ttk.Scrollbar(preview_win, orient='vertical', command=text_widget.yview)
            scrollbar_x = ttk.Scrollbar(preview_win, orient='horizontal', command=text_widget.xview)
            text_widget.configure(yscrollcommand=scrollbar_y.set, xscrollcommand=scrollbar_x.set)
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate preview: {e}")
    
    def apply_firewall_profile(self):
        """Apply the selected firewall profile."""
        profile_id = self.profile_var.get()
        custom_ports = self._parse_custom_ports()
        
        # Confirm with user
        msg = f"Apply '{profile_id}' firewall profile?\n\n"
        msg += "⚠️ This will modify your firewall rules.\n"
        msg += "A backup will be created before changes.\n\n"
        msg += "Are you sure you want to continue?"
        
        if not messagebox.askyesno("Confirm Firewall Change", msg):
            return
        
        try:
            success, message = self.fw_manager.apply_profile(profile_id, custom_ports)
            
            if success:
                messagebox.showinfo("Success", message)
                self.refresh_security()
            else:
                messagebox.showerror("Error", message)
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to apply profile: {e}")
    
    def _parse_custom_ports(self):
        """Parse custom ports from entry field."""
        custom_text = self.entry_custom_ports.get().strip()
        if not custom_text:
            return None
        
        custom_ports = []
        for port_str in custom_text.split(","):
            port_str = port_str.strip()
            if port_str.isdigit():
                custom_ports.append({
                    "port": int(port_str),
                    "proto": "tcp",
                    "name": f"Custom ({port_str})"
                })
        
        return custom_ports if custom_ports else None

    # ==================== AUDIT TAB ====================
    def setup_audit(self):
        from .security import SystemAuditor, CISChecker
        
        self.sys_auditor = SystemAuditor()
        self.cis_checker = CISChecker()
        
        # --- Lynis Status Section ---
        lynis_frame = ttk.LabelFrame(self.audit_frame, text="Lynis Security Auditor", padding=10)
        lynis_frame.pack(fill='x', padx=10, pady=5)
        
        self.lbl_lynis_status = ttk.Label(lynis_frame, text="Checking...")
        self.lbl_lynis_status.pack(side='left', padx=5)
        
        self.btn_lynis_action = ttk.Button(lynis_frame, text="...", command=self.run_lynis_audit)
        self.btn_lynis_action.pack(side='left', padx=5)
        
        ttk.Button(lynis_frame, text="🔄 Refresh", command=self.refresh_lynis_status).pack(side='left', padx=5)
        
        # Initial status check
        self.refresh_lynis_status()
        
        # --- CIS Benchmark Section ---
        cis_frame = ttk.LabelFrame(self.audit_frame, text="CIS Benchmark Checks", padding=10)
        cis_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Summary row
        self.cis_summary_frame = ttk.Frame(cis_frame)
        self.cis_summary_frame.pack(fill='x', pady=5)
        
        self.lbl_cis_score = ttk.Label(self.cis_summary_frame, text="Score: --", font=('Helvetica', 12, 'bold'))
        self.lbl_cis_score.pack(side='left', padx=10)
        
        self.lbl_cis_summary = ttk.Label(self.cis_summary_frame, text="Run scan to see results")
        self.lbl_cis_summary.pack(side='left', padx=10)
        
        ttk.Button(self.cis_summary_frame, text="Run CIS Checks", command=self.run_cis_checks).pack(side='right', padx=5)
        
        # Results treeview
        columns = ("ID", "Category", "Title", "Severity", "Status")
        self.cis_tree = ttk.Treeview(cis_frame, columns=columns, show='headings', height=10)
        
        self.cis_tree.heading("ID", text="ID")
        self.cis_tree.heading("Category", text="Category")
        self.cis_tree.heading("Title", text="Title")
        self.cis_tree.heading("Severity", text="Severity")
        self.cis_tree.heading("Status", text="Status")
        
        self.cis_tree.column("ID", width=70)
        self.cis_tree.column("Category", width=100)
        self.cis_tree.column("Title", width=300)
        self.cis_tree.column("Severity", width=80)
        self.cis_tree.column("Status", width=80)
        
        self.cis_tree.pack(fill='both', expand=True, side='left')
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(cis_frame, orient='vertical', command=self.cis_tree.yview)
        scrollbar.pack(side='right', fill='y')
        self.cis_tree.configure(yscrollcommand=scrollbar.set)
        
        # Bind selection
        self.cis_tree.bind('<<TreeviewSelect>>', self.on_cis_check_selected)
        
        # Details and fix section
        details_frame = ttk.LabelFrame(self.audit_frame, text="Check Details", padding=10)
        details_frame.pack(fill='x', padx=10, pady=5)
        
        self.lbl_check_details = ttk.Label(details_frame, text="Select a check to see details", wraplength=700)
        self.lbl_check_details.pack(anchor='w', pady=5)
        
        self.btn_apply_fix = ttk.Button(details_frame, text="Apply Fix", command=self.apply_cis_fix, state='disabled')
        self.btn_apply_fix.pack(side='left', padx=5)
        
        self.selected_check_id = None
    
    def refresh_lynis_status(self):
        """Re-detect Lynis installation status."""
        self.sys_auditor._detect_lynis()
        
        if self.sys_auditor.is_lynis_available():
            self.lbl_lynis_status.config(text="Lynis Status: ✅ Installed")
            self.btn_lynis_action.config(text="Run Lynis Audit", command=self.run_lynis_audit)
        else:
            self.lbl_lynis_status.config(text="Lynis Status: ❌ Not Installed")
            self.btn_lynis_action.config(text="Install Instructions", command=self.show_lynis_install)
    
    def run_lynis_audit(self):
        """Run Lynis security audit."""
        messagebox.showinfo("Lynis Audit", "Running Lynis audit... This may take a few minutes.")
        
        try:
            result = self.sys_auditor.run_lynis_audit(quick=True)
            
            if result.get("success"):
                score = result.get("hardening_index", 0)
                warnings = len(result.get("warnings", []))
                suggestions = len(result.get("suggestions", []))
                
                msg = f"Lynis Audit Complete!\n\n"
                msg += f"Hardening Index: {score}/100\n"
                msg += f"Warnings: {warnings}\n"
                msg += f"Suggestions: {suggestions}"
                
                messagebox.showinfo("Lynis Results", msg)
            else:
                messagebox.showerror("Error", result.get("error", "Unknown error"))
        except Exception as e:
            messagebox.showerror("Error", f"Failed to run Lynis: {e}")
    
    def show_lynis_install(self):
        """Show Lynis installation instructions."""
        instructions = self.sys_auditor.get_lynis_install_instructions()
        
        # Show in popup window
        win = tk.Toplevel(self.root)
        win.title("Lynis Installation")
        win.geometry("500x300")
        
        text_widget = tk.Text(win, wrap='word')
        text_widget.pack(fill='both', expand=True, padx=10, pady=10)
        text_widget.insert('1.0', instructions)
        text_widget.config(state='disabled')
    
    def run_cis_checks(self):
        """Run CIS benchmark checks."""
        # Clear existing items
        for item in self.cis_tree.get_children():
            self.cis_tree.delete(item)
        
        try:
            results = self.cis_checker.run_all_checks()
            summary = self.cis_checker.get_summary()
            
            # Update summary labels
            score = summary["score"]
            self.lbl_cis_score.config(text=f"Score: {score}/100")
            
            status_text = f"✅ {summary['passed']} passed | ❌ {summary['failed']} failed"
            if summary['critical_failed'] > 0:
                status_text += f" (🔴 {summary['critical_failed']} critical)"
            self.lbl_cis_summary.config(text=status_text)
            
            # Populate tree
            for result in results:
                status = "✅ PASS" if result["passed"] else "❌ FAIL"
                severity = result["severity"].upper()
                
                tag = "pass" if result["passed"] else f"fail_{result['severity']}"
                
                self.cis_tree.insert("", "end", iid=result["id"], values=(
                    result["id"],
                    result["category"],
                    result["title"],
                    severity,
                    status,
                ), tags=(tag,))
            
            # Configure tag colors
            self.cis_tree.tag_configure("pass", foreground="green")
            self.cis_tree.tag_configure("fail_critical", foreground="red")
            self.cis_tree.tag_configure("fail_high", foreground="orange")
            self.cis_tree.tag_configure("fail_medium", foreground="goldenrod")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to run CIS checks: {e}")
    
    def on_cis_check_selected(self, event=None):
        """Handle CIS check selection."""
        selection = self.cis_tree.selection()
        if not selection:
            return
        
        check_id = selection[0]
        self.selected_check_id = check_id
        
        # Find the result for this check
        for result in self.cis_checker.results:
            if result["id"] == check_id:
                details = f"{result['title']}\n\n"
                details += f"Description: {result['description']}\n\n"
                details += f"Remediation: {result['remediation']}\n\n"
                if result.get("output"):
                    details += f"Current Output: {result['output'][:200]}"
                
                self.lbl_check_details.config(text=details)
                
                # Enable fix button if fix is available and check failed
                if not result["passed"] and result.get("fix_cmd"):
                    self.btn_apply_fix.config(state='normal')
                else:
                    self.btn_apply_fix.config(state='disabled')
                break
    
    def apply_cis_fix(self):
        """Apply fix for the selected CIS check."""
        if not self.selected_check_id:
            return
        
        # Confirm with user
        if not messagebox.askyesno("Apply Fix", 
            f"Apply fix for {self.selected_check_id}?\n\nThis will modify system configuration."):
            return
        
        try:
            success, message = self.cis_checker.apply_fix(self.selected_check_id)
            
            if success:
                messagebox.showinfo("Success", message)
                # Re-run checks to update status
                self.run_cis_checks()
            else:
                messagebox.showerror("Error", message)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to apply fix: {e}")

    # ==================== AI ASSISTANT TAB ====================
    def setup_ai_assistant(self):
        """Setup the AI Assistant tab."""
        # --- Control Frame ---
        ctrl_frame = ttk.Frame(self.ai_frame, padding=10)
        ctrl_frame.pack(fill='x')
        
        self.lbl_ollama_status = ttk.Label(ctrl_frame, text="Ollama Status: Checking...")
        self.lbl_ollama_status.pack(side='left', padx=5)
        
        ttk.Label(ctrl_frame, text="Model:").pack(side='left', padx=(20, 5))
        self.model_var = tk.StringVar()
        self.model_combo = ttk.Combobox(ctrl_frame, textvariable=self.model_var, state='readonly', width=20)
        self.model_combo.pack(side='left', padx=5)
        
        ttk.Button(ctrl_frame, text="🔄 Refresh", command=self.refresh_ai_status).pack(side='left', padx=5)
        
        self.btn_install_ollama = ttk.Button(ctrl_frame, text="⬇️ Install Ollama", command=self.run_ollama_installer)
        self.btn_install_ollama.pack(side='left', padx=5)
        self.btn_install_ollama.pack_forget() # Hidden by default
        
        ttk.Button(ctrl_frame, text="🛡️ Analyze System", command=self.analyze_system_ai).pack(side='right', padx=5)
        
        # --- Chat Area ---
        chat_frame = ttk.Frame(self.ai_frame, padding=10)
        chat_frame.pack(fill='both', expand=True)
        
        self.chat_display = scrolledtext.ScrolledText(chat_frame, wrap='word', state='disabled', height=15)
        self.chat_display.pack(fill='both', expand=True)
        
        # Configure tags for colors
        self.chat_display.tag_configure("user", foreground="blue", font=('Helvetica', 10, 'bold'))
        self.chat_display.tag_configure("ai", foreground="green", font=('Helvetica', 10, 'bold'))
        self.chat_display.tag_configure("system", foreground="gray", font=('Helvetica', 9, 'italic'))
        
        # --- Input Area ---
        input_frame = ttk.Frame(self.ai_frame, padding=10)
        input_frame.pack(fill='x')
        
        self.entry_msg = ttk.Entry(input_frame)
        self.entry_msg.pack(fill='x', side='left', expand=True, padx=(0, 10))
        self.entry_msg.bind('<Return>', lambda e: self.send_ai_message())
        
        self.btn_send = ttk.Button(input_frame, text="Send", command=self.send_ai_message)
        self.btn_send.pack(side='right')
        
        # Initial status check
        self.refresh_ai_status()

    def refresh_ai_status(self):
        """Check Ollama and update model list."""
        is_running = self.ai_assistant.check_ollama()
        if is_running:
            self.lbl_ollama_status.config(text="Ollama Status: ✅ Running", foreground="green")
            self.btn_install_ollama.pack_forget()
            models = self.ai_assistant.get_available_models()
            if models:
                self.model_combo['values'] = models
                if not self.model_var.get() or self.model_var.get() not in models:
                    self.model_var.set(models[0])
            else:
                self.model_combo['values'] = ["No models found"]
                self.model_var.set("No models found")
        else:
            self.lbl_ollama_status.config(text="Ollama Status: ❌ Not Running", foreground="red")
            self.btn_install_ollama.pack(side='left', padx=5)
            self.model_combo['values'] = []
            self.model_var.set("")

    def run_ollama_installer(self):
        """Run the bundled Ollama installer in a background thread."""
        if not messagebox.askyesno("Install Ollama", 
            "This will download and install Ollama, set up a SysV init script (/etc/rc.d/rc.ollama), "
            "and configure it to start on boot via /etc/rc.d/rc.local.\n\n"
            "Root privileges will be required. Proceed?"):
            return
            
        self.append_chat("system", "Starting Ollama installation... Please check for authentication prompt.")
        self.btn_install_ollama.config(state='disabled')
        
        threading.Thread(target=self._ollama_installer_thread, daemon=True).start()

    def _ollama_installer_thread(self):
        """Background thread for Ollama installation."""
        try:
            success, output = self.ai_assistant.install_ollama()
            if success:
                self.root.after(0, lambda: self.append_chat("system", "Ollama installation successful!"))
                self.root.after(0, self.refresh_ai_status)
            else:
                self.root.after(0, lambda: messagebox.showerror("Installation Failed", output))
                self.root.after(0, lambda: self.append_chat("system", f"Installation error: {output}"))
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", str(e)))
        finally:
            self.root.after(0, lambda: self.btn_install_ollama.config(state='normal'))

    def append_chat(self, role, message):
        """Append a message to the chat display."""
        self.chat_display.config(state='normal')
        if role == "user":
            self.chat_display.insert('end', "\nYou:\n", "user")
            self.chat_display.insert('end', f"{message}\n")
        elif role == "ai":
            self.chat_display.insert('end', "\nAssistant:\n", "ai")
            self.chat_display.insert('end', f"{message}\n")
        elif role == "system":
            self.chat_display.insert('end', f"\n[ {message} ]\n", "system")
        
        self.chat_display.config(state='disabled')
        self.chat_display.see('end')

    def send_ai_message(self):
        """Send user message to AI in a separate thread."""
        msg = self.entry_msg.get().strip()
        if not msg:
            return
            
        model = self.model_var.get()
        if not model or model == "No models found":
            messagebox.showwarning("Warning", "Please select a valid Ollama model.")
            return

        self.entry_msg.delete(0, 'end')
        self.append_chat("user", msg)
        self.chat_history.append({"role": "user", "content": msg})
        
        # Disable input while thinking
        self.btn_send.config(state='disabled')
        self.append_chat("system", "Thinking...")
        
        threading.Thread(target=self._ai_request_thread, args=(model,), daemon=True).start()

    def _ai_request_thread(self, model):
        """Threaded function to get AI response."""
        try:
            # We could inject system context here too if it's the first message
            response = self.ai_assistant.generate_chat_response(model, self.chat_history)
            
            # Update UI from thread
            self.root.after(0, lambda: self._handle_ai_response(response))
        except Exception as e:
            self.root.after(0, lambda: self.append_chat("system", f"Error: {str(e)}"))
            self.root.after(0, lambda: self.btn_send.config(state='normal'))

    def _handle_ai_response(self, response):
        """Handle AI response in GUI thread."""
        self.chat_history.append({"role": "assistant", "content": response})
        # Remove "Thinking..." or just append
        self.append_chat("ai", response)
        self.btn_send.config(state='normal')

    def analyze_system_ai(self):
        """Gathers system context and asks for analysis."""
        model = self.model_var.get()
        if not model or model == "No models found":
            messagebox.showwarning("Warning", "Please select a valid Ollama model.")
            return

        self.append_chat("system", "Gathering system context for analysis...")
        
        # Gather data
        sys_info = {
            "version": sysinfo.get_slackware_version(),
            "kernel": sysinfo.get_kernel_version(),
            "hostname": sysinfo.get_hostname()
        }
        
        security_data = {
            "services": self.svc_scanner.services if hasattr(self, 'svc_scanner') else [],
            "firewall_status": self.fw_analyzer.get_status_summary() if hasattr(self, 'fw_analyzer') else "Unknown",
            "audit_results": self.cis_checker.results if hasattr(self, 'cis_checker') else []
        }
        
        prompt = self.ai_assistant.get_system_context_prompt(sys_info, security_data)
        
        # Start a new conversation with context
        self.chat_history = [{"role": "system", "content": prompt}]
        self.append_chat("system", "System context sent. Waiting for analysis...")
        
        self.btn_send.config(state='disabled')
        threading.Thread(target=self._ai_request_thread, args=(model,), daemon=True).start()
