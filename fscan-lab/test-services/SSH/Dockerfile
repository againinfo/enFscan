# Ubuntu
FROM ubuntu:latest

# SSH + 
RUN apt-get update && apt-get install -y \
    openssh-server \
    telnet \
    curl \
    wget \
    netcat-traditional \
    net-tools \
    iputils-ping \
    dnsutils \
    vim \
    && rm -rf /var/lib/apt/lists/*

# SSH
RUN mkdir /var/run/sshd

# rootSSH
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
RUN echo 'root:Aa123456789' | chpasswd

# fscan
RUN useradd -m admin && echo 'admin:admin' | chpasswd && \
    useradd -m test && echo 'test:123456' | chpasswd && \
    useradd -m user && echo 'user:password' | chpasswd && \
    echo 'root:root' | chpasswd

# ubuntuUbuntu
RUN mkdir -p /home/ubuntu/.ssh && \
    chmod 700 /home/ubuntu/.ssh

# SSH
COPY test_key.pub /home/ubuntu/.ssh/authorized_keys
COPY test_key_root.pub /root/.ssh/authorized_keys

# 
RUN chmod 600 /home/ubuntu/.ssh/authorized_keys && \
    chown -R ubuntu:ubuntu /home/ubuntu/.ssh && \
    mkdir -p /root/.ssh && chmod 700 /root/.ssh && \
    chmod 600 /root/.ssh/authorized_keys

#  frp  (v0.65.0)
RUN wget -q https://github.com/fatedier/frp/releases/download/v0.65.0/frp_0.65.0_linux_amd64.tar.gz && \
    tar -xzf frp_0.65.0_linux_amd64.tar.gz && \
    mv frp_0.65.0_linux_amd64/frps /usr/local/bin/frps && \
    chmod +x /usr/local/bin/frps && \
    rm -rf frp_0.65.0_linux_amd64*

#  frp 
RUN mkdir -p /etc/frp

# 22SSH7000FRP
EXPOSE 22 7000

# 
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# SSH
ENTRYPOINT ["/entrypoint.sh"]