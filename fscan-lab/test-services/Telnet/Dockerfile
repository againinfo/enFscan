FROM busybox:latest

# 
RUN ["busybox", "telnetd", "--help"]

# 
RUN adduser -D -h /home/test test && \
    echo "test:123456" | chpasswd

# 
RUN adduser -D -h /home/admin admin && \
    echo "admin:admin" | chpasswd

#  Telnet 
EXPOSE 23

#  Telnet 
CMD ["busybox", "telnetd", "-F", "-l", "/bin/sh"]