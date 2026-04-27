FROM ubuntu:20.04

#  Samba 
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
    samba \
    samba-common-bin \
    && rm -rf /var/lib/apt/lists/*

# 
RUN mkdir -p /shared/documents /shared/backups

#  Samba  ()
RUN useradd -M -s /sbin/nologin printer && \
    (echo 'printer123'; echo 'printer123') | smbpasswd -s -a printer && \
    useradd -M -s /sbin/nologin administrator && \
    (echo 'admin123'; echo 'admin123') | smbpasswd -s -a administrator && \
    useradd -M -s /sbin/nologin admin && \
    (echo 'admin'; echo 'admin') | smbpasswd -s -a admin && \
    useradd -M -s /sbin/nologin guest && \
    (echo 'guest'; echo 'guest') | smbpasswd -s -a guest

#  Samba
RUN printf '[global]\n\
   workgroup = WORKGROUP\n\
   server string = Office Printer Server\n\
   security = user\n\
   map to guest = Never\n\
   dns proxy = no\n\
   passdb backend = tdbsam\n\
\n\
[print$]\n\
   comment = Printer Drivers Share\n\
   path = /shared/documents\n\
   browseable = yes\n\
   read only = no\n\
   guest ok = no\n\
   valid users = printer administrator admin guest\n\
\n\
[backup]\n\
   comment = Printer Backup Files\n\
   path = /shared/backups\n\
   browseable = yes\n\
   read only = no\n\
   guest ok = no\n\
   valid users = printer administrator admin guest\n' > /etc/samba/smb.conf

#  SMB 
EXPOSE 139 445

#  Samba 
CMD ["smbd", "--foreground", "--no-process-group"]
