# Oracle
FROM container-registry.oracle.com/database/express:21.3.0-xe

# 
ENV ORACLE_PWD=123456
ENV ORACLE_CHARACTERSET=AL32UTF8

# 1521
EXPOSE 1521 5500

# 
HEALTHCHECK --interval=30s --timeout=30s --start-period=5m --retries=3 \
  CMD nc -z localhost 1521 || exit 1