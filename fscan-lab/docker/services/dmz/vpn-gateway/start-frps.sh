#!/bin/bash
# FRP 
#  frps 

echo "[+]  FRP ..."
nohup /usr/local/bin/frps -c /etc/frp/frps.ini > /var/log/frps.log 2>&1 &

if [ $? -eq 0 ]; then
    echo "[+] FRP "
    echo "[+] : 7000"
    echo "[+] Dashboard: http://10.10.1.13:7500 (admin/fscan_lab_frp)"
    echo "[+] : /var/log/frps.log"
else
    echo "[-] FRP "
    exit 1
fi
