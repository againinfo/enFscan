FROM ubuntu:20.04

# SNMP
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y snmpd && \
    rm -rf /var/lib/apt/lists/*

# 
RUN cp /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.orig

# 
RUN echo "rocommunity public default" > /etc/snmp/snmpd.conf && \
    echo "rocommunity private default" >> /etc/snmp/snmpd.conf && \
    echo "rocommunity cisco default" >> /etc/snmp/snmpd.conf && \
    echo "rocommunity community default" >> /etc/snmp/snmpd.conf && \
    # 
    echo "agentAddress udp:161,udp6:[::1]:161" >> /etc/snmp/snmpd.conf

# SNMP
EXPOSE 161/udp

# SNMP
CMD ["snmpd", "-f", "-Lo", "-C", "-c", "/etc/snmp/snmpd.conf"]