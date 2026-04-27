# MySQL
FROM mysql:latest

# 
ENV MYSQL_ROOT_PASSWORD=Password
ENV MYSQL_DATABASE=mydb

# 3306
EXPOSE 3306

# MySQL
# 
COPY my.cnf /etc/mysql/conf.d/my.cnf

# 
HEALTHCHECK --interval=30s --timeout=3s \
  CMD mysql -uroot -p"${MYSQL_ROOT_PASSWORD}" -e "SELECT 1" || exit 1