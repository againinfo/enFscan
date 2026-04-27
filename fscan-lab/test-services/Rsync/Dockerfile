FROM ubuntu:20.04

# rsync
RUN apt-get update && \
    apt-get install -y rsync

# 
RUN mkdir -p /data/public && \
    mkdir -p /data/secure && \
    useradd -m testuser && \
    echo "testuser:123456" | chpasswd

# 
RUN echo 'pid file = /var/run/rsyncd.pid' > /etc/rsyncd.conf && \
    echo 'log file = /var/log/rsyncd.log' >> /etc/rsyncd.conf && \
    echo 'transfer logging = yes' >> /etc/rsyncd.conf && \
    echo 'use chroot = yes' >> /etc/rsyncd.conf && \
    echo '[public]' >> /etc/rsyncd.conf && \
    echo 'path = /data/public' >> /etc/rsyncd.conf && \
    echo 'comment = Public Share' >> /etc/rsyncd.conf && \
    echo 'read only = yes' >> /etc/rsyncd.conf && \
    echo 'auth users = *' >> /etc/rsyncd.conf && \
    echo 'secrets file = /etc/rsyncd.secrets' >> /etc/rsyncd.conf && \
    echo '[anonymous]' >> /etc/rsyncd.conf && \
    echo 'path = /data/public' >> /etc/rsyncd.conf && \
    echo 'comment = Anonymous Share' >> /etc/rsyncd.conf && \
    echo 'read only = yes' >> /etc/rsyncd.conf && \
    echo 'auth users = ' >> /etc/rsyncd.conf

# fscan
RUN echo 'root:123456' > /etc/rsyncd.secrets && \
    echo 'admin:admin' >> /etc/rsyncd.secrets && \
    echo 'backup:backup' >> /etc/rsyncd.secrets && \
    chmod 600 /etc/rsyncd.secrets

# Rsync
EXPOSE 873

# rsync
CMD ["rsync", "--daemon", "--no-detach", "--config=/etc/rsyncd.conf"]