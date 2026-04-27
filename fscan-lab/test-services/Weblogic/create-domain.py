import os

# 
readTemplate("/u01/oracle/wlserver/common/templates/wls/wls.jar")

# 
cd('/Security/base_domain/User/weblogic')
cmo.setPassword('weblogic123')

# 
cd('/')
cmo.setName('base_domain')
setOption('DomainName', 'base_domain')
setOption('ServerStartMode', 'dev')
setOption('OverwriteDomain', 'true')

# 
cd('/Servers/AdminServer')
set('ListenAddress', '')
set('ListenPort', 7001)

# 
writeDomain('/u01/oracle/user_projects/domains/base_domain')
closeTemplate()

exit()