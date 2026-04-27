FROM tomcat:9.0-jdk8

# 
RUN rm -rf /usr/local/tomcat/webapps/*

# tomcat-users.xml
COPY tomcat-users.xml /usr/local/tomcat/conf/

# manager
COPY context.xml /usr/local/tomcat/webapps.dist/manager/META-INF/
COPY context.xml /usr/local/tomcat/webapps.dist/host-manager/META-INF/

# 
RUN cp -r /usr/local/tomcat/webapps.dist/* /usr/local/tomcat/webapps/

EXPOSE 8080
CMD ["catalina.sh", "run"]