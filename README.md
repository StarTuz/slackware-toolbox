# Slackware Toolbox

A comprehensive GUI application for Slackware Linux system administration and security management.

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Platform](https://img.shields.io/badge/platform-Slackware-red.svg)

## Features

### 📊 Dashboard
- System information at a glance (hostname, Slackware version, kernel)
- Real-time CPU, Memory, and Disk monitoring
- Last update timestamp

### 🔧 Housekeeping
- Sudo configuration with profiles (Standard/Strict)
- Package cache cleaning
- Granular sudo options (timeout, pwfeedback, insults)

### 📦 Slack Package
- Third-party repository management (slackpkg+)
- Mirror selection with version-change warnings
- GPG key updates
- Repository toggling

### 🔒 Security
- **Service Scanner**: Detects all listening ports with risk classification
- **Firewall Analyzer**: Parses iptables/firewalld rules
- **Hardening Profiles**: Workstation, Server, Paranoid modes
- Safe rule application with automatic backups

### 🔍 Audit
- **Lynis Integration**: Full security auditing
- **CIS Benchmark Checks**: 12+ custom checks for Slackware
- One-click remediation for failed checks
- Security score tracking

### 🤖 AI Assistant
- Local LLM integration via Ollama
- One-click Ollama installer for Slackware (SysV init)
- System-aware recommendations
- Interactive security analysis

## Installation

### Via pipx (Recommended for Users)
```bash
pipx install .
```

### Via pip
```bash
pip install .
```

### Slackware Package (SlackBuild)
```bash
cd packaging
./slackware-toolbox.SlackBuild
installpkg /tmp/slackware-toolbox-*.tgz
```

## Requirements

- Python 3.8+
- Tkinter (usually included with Python)
- Slackware Linux (14.2+, 15.0, or -current)

### Optional
- Lynis (for enhanced security auditing)
- Ollama (for AI assistant features)

## Usage

```bash
slackware-toolbox
```

The application will use PolicyKit (pkexec) for privilege escalation when needed.
No passwords are stored by the application.

## Screenshots

*Coming soon*

## Development

```bash
# Clone the repository
git clone https://github.com/StarTuz/slackware-toolbox.git
cd slackware-toolbox

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install in development mode
pip install -e .

# Run tests
python -m unittest discover tests
```

## Project Structure

```
slackware_toolbox/
├── __init__.py
├── __main__.py          # Entry point
├── gui.py               # Main GUI application
├── config_manager.py    # Configuration management
├── system_info.py       # System information/metrics
├── ai_assistant.py      # AI Assistant logic
├── utils.py             # Utility functions
├── data/
│   └── scripts/
│       └── install_ollama.sh # Ollama installer script
└── security/
    ├── service_scanner.py    # Port scanning
    ├── firewall_analyzer.py  # Firewall analysis
    ├── firewall_manager.py   # Firewall management
    └── system_auditor.py     # Security auditing
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- Slackware Linux team
- Lynis project (CISOfy)
- CIS Benchmarks

## Author

Your Name - your@email.com

## Changelog

### v0.1.0 (Initial Release)
- Dashboard with system information
- Housekeeping (sudo configuration, package cleanup)
- Repository management (slackpkg+, mirrors)
- Security scanner and firewall hardening
- CIS benchmark auditing
