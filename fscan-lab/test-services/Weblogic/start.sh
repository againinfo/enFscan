#!/bin/bash

# 
wlst.sh -skipWLSModuleScanning /u01/oracle/create-domain.py

# 
sleep 5

# 
/u01/oracle/user_projects/domains/base_domain/bin/startWebLogic.sh