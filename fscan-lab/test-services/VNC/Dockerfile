FROM ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Asia/Shanghai

# 
RUN apt-get update && apt-get install -y \
    tightvncserver \
    xfce4 \
    xfce4-terminal \
    supervisor

# 
RUN useradd -m vncuser
ENV USER=vncuser
ENV HOME=/home/vncuser

# supervisor
RUN mkdir -p /var/log/supervisor
COPY supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# vncuser
USER vncuser
WORKDIR /home/vncuser

# 
RUN touch ~/.Xauthority
RUN mkdir -p ~/.vnc

# 
RUN echo '#!/bin/bash\nxrdb $HOME/.Xresources\nstartxfce4 &' > ~/.vnc/xstartup
RUN chmod +x ~/.vnc/xstartup

# VNC
RUN echo "123456" | vncpasswd -f > ~/.vnc/passwd
RUN chmod 600 ~/.vnc/passwd

# rootsupervisor
USER root

# VNC
EXPOSE 5901

# supervisor
CMD ["/usr/bin/supervisord"]