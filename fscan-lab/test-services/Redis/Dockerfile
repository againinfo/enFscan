FROM redis:5.0.1

# 
RUN mkdir -p /root/.ssh && \
    mkdir -p /var/spool/cron && \
    mkdir -p /var/spool/cron/crontabs && \
    mkdir -p /var/www/html && \
    mkdir -p /etc/redis && \
    mkdir -p /tmp/test && \
    chmod 755 /root && \
    chmod -R 777 /root/.ssh && \
    chmod -R 777 /var/spool/cron && \
    chmod -R 777 /var/spool/cron/crontabs && \
    chmod -R 777 /var/www/html && \
    chmod -R 777 /etc/redis && \
    chmod -R 777 /tmp/test && \
    echo "" > /tmp/test/test.txt

# Redis
RUN echo "port 6379\n\
bind 0.0.0.0\n\
dir /data\n\
dbfilename dump.rdb\n\
protected-mode no\n\
daemonize no\n\
appendonly no\n\
requirepass \"\"\n\
" > /etc/redis/redis.conf

WORKDIR /data

EXPOSE 6379

# Redis
CMD ["redis-server", "/etc/redis/redis.conf"]