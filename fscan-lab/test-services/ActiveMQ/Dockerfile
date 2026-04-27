FROM rmohr/activemq:5.15.9

# STOMP
COPY activemq.xml /opt/activemq/conf/activemq.xml

# STOMP
EXPOSE 61613 61614

# 
ENV ACTIVEMQ_OPTS_MEMORY="-Xms64M -Xmx512M"
ENV ACTIVEMQ_OPTS="-Djava.util.logging.config.file=logging.properties -Djava.security.auth.login.config=/opt/activemq/conf/login.config"

# ActiveMQ
CMD ["/opt/activemq/bin/activemq", "console"]