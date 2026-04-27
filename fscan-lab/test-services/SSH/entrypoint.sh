#!/bin/bash
# SSHDocker volumeWindows777
if [ -f /root/.ssh/authorized_keys ]; then
    chmod 600 /root/.ssh/authorized_keys
    chown root:root /root/.ssh/authorized_keys
fi

# .ssh
chmod 700 /root/.ssh

# SSH
exec /usr/sbin/sshd -D
