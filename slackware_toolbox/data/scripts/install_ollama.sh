#!/bin/sh
#
# install_ollama.sh - Automated Ollama Installer for Slackware
# Bundled with Slackware Toolbox
#

set -e

OLLAMA_BIN=/usr/local/bin/ollama
RC_OLLAMA=/etc/rc.d/rc.ollama
RC_LOCAL=/etc/rc.d/rc.local
LOG_FILE=/var/log/ollama_install.log

echo "Starting Ollama installation on Slackware..." | tee $LOG_FILE

# 1. Download and Install Binary
if [ ! -f $OLLAMA_BIN ]; then
    echo "Downloading Ollama binary..." | tee -a $LOG_FILE
    TEMP_DIR=$(mktemp -d)
    curl -L https://ollama.com/download/ollama-linux-amd64.tgz -o $TEMP_DIR/ollama.tgz
    
    echo "Extracting to /usr/local..." | tee -a $LOG_FILE
    tar -C /usr/local -xzf $TEMP_DIR/ollama.tgz
    rm -rf $TEMP_DIR
    echo "Ollama binary installed to $OLLAMA_BIN" | tee -a $LOG_FILE
else
    echo "Ollama binary already exists at $OLLAMA_BIN" | tee -a $LOG_FILE
fi

# 2. Create Init Script
echo "Creating $RC_OLLAMA..." | tee -a $LOG_FILE
cat <<EOF > $RC_OLLAMA
#!/bin/sh
#
# /etc/rc.d/rc.ollama
#
# Start/stop/restart the Ollama server.
#

OLLAMA_BIN=/usr/local/bin/ollama
LOG_FILE=/var/log/ollama.log

ollama_start() {
  if [ -x \$OLLAMA_BIN ]; then
    if pgrep -f "ollama serve" > /dev/null; then
      echo "Ollama is already running."
    else
      echo "Starting Ollama server..."
      OLLAMA_HOST=0.0.0.0:11434 \$OLLAMA_BIN serve > \$LOG_FILE 2>&1 &
    fi
  fi
}

ollama_stop() {
  echo "Stopping Ollama server..."
  pkill -f "ollama serve"
}

ollama_restart() {
  ollama_stop
  sleep 2
  ollama_start
}

case "\$1" in
'start')
  ollama_start
  ;;
'stop')
  ollama_stop
  ;;
'restart')
  ollama_restart
  ;;
*)
  echo "usage \$0 start|stop|restart"
esac
EOF

chmod +x $RC_OLLAMA
echo "$RC_OLLAMA created and made executable." | tee -a $LOG_FILE

# 3. Enable on Boot via rc.local
if grep -q "rc.ollama" $RC_LOCAL; then
    echo "Ollama is already configured in $RC_LOCAL" | tee -a $LOG_FILE
else
    echo "Adding Ollama to $RC_LOCAL for boot persistence..." | tee -a $LOG_FILE
    cat <<EOF >> $RC_LOCAL

# Start Ollama server (added by Slackware Toolbox)
if [ -x /etc/rc.d/rc.ollama ]; then
  /etc/rc.d/rc.ollama start
fi
EOF
fi

# 4. Start the service
echo "Starting Ollama service..." | tee -a $LOG_FILE
$RC_OLLAMA start

echo "Ollama installation complete!" | tee -a $LOG_FILE
