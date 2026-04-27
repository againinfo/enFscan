FROM osixia/openldap:1.5.0

# 
ENV LDAP_ORGANISATION="Example Inc"
ENV LDAP_DOMAIN="example.com"
ENV LDAP_BASE_DN="dc=example,dc=com"
# 
ENV LDAP_ADMIN_PASSWORD="Aa123456789"
# 
ENV LDAP_READONLY_USER="true"
ENV LDAP_READONLY_USER_USERNAME="readonly"
ENV LDAP_READONLY_USER_PASSWORD="readonly"

# 
EXPOSE 389 636

# 
COPY bootstrap.ldif /container/service/slapd/assets/config/bootstrap/ldif/custom/