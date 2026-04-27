# Fscan

[English](README_EN.md)



****: 2.1.2

## 

### 
- **** - ICMP/PingB/C
- **** - TCP133(web/db/service/all)
- **** - 20+
- **Web** - CMSWebWAF/CDN(40+)

### 
- **** - 28(SSH/RDP/SMB/FTP/MySQL/MSSQL/Oracle/Redis)
- **Hash** - NTLM Hash(SMB/WMI)
- **SSH** - 
- **** - 100+{user}

### 
- **** - MS17-010()SMBGhost(CVE-2020-0796)
- **** - Redis/MongoDB/Memcached/Elasticsearch
- **POC** - WebPOCXray POC
- **DNSLog** - DNSLog

### 
- **Redis** - WebShellRCE
- **MS17-010** - ShellCode
- **SSH** - 

### 
- **** - 
- **** - (MiniDump)
- **** - SystemdWindowsLD_PRELOAD
- **Shell** - ShellShellSOCKS5
- **** - 
- **** - 

### 
- **** - IP/CIDR//URL
- **** - 
- **** - TXT/JSON/CSV
- **** - Banner

### 
- **** - HTTP/SOCKS5
- **** - 
- **** - Web
- **** - 

### 
- **Web** - ( -tags web)
- **Lab** - Docker
- **** - /Web/
- **** - (-lang zh/en)
- **** - JSON(-perf)

## v2.1.0 

>  **262**30120541420

### 
- **** - Config/State
- **SMB** - smb/smb2/smbghost/smbinfosmb_protocol.go
- **** - Nmapfallback
- **** - TXT+
- **i18n** - go-i18ncore/plugins/webscan
- **HostInfo** - Portsstringint
- **** - clusterpoc(125→30)EnhancedPortScan(111→20)
- **** - P0-P2deadcode
- **** - LogDebug(71→18)

### 
- **** - 
- **** - map[string]boolmap[string]struct{}
- **** - 
- **** - SOCKS5
- **** - +
- **CEL** - POCCEL
- **** - proxyFailurePatterns/resourceExhaustedPatterns/sslSecondProbes
- **** - 
- **** - 

### 
- **Web** - 
- **POC** - xrayafrogPOC
- **** - +
- **** - FingerprintHub(3139)
- **Favicon** - mmh3MD5hash
- **** - 
- **** - 
- **** - HTTP/HTTPS
- **** - VPN(-iface)
- **** - (-ehf)
- **ICMP** - 
- **** - 
- **RDP** - grdp
- **SMB/FTP** - 
- **302** - 
- **TXTURL** - WebURL
- **nmap** - //
- **** - Build Tags//Web
- **** - 62133
- **** - 
- **HTTP** - 
- **** - pprofbenchmark
- **TCP** - TCP
- **fscan-lab** - 
- **Redis** - Redis(//WebShell/RCE)
- **rsync** - go-rsync

### Bug120
- **RDPpanic** - (#551)
- **** - (#304)
- **JSON** - (#446)
- **Redis** - (#447)
- **** - (#469)
- **Nmap** - bug(#478)
- **** - webtitle/webpoc(#474)
- **MySQL** - information_schema
- **** - 
- **Context** - 22
- **ICMP** - 
- **IPv6** - 4
- **POC** - Context
- **Ctrl+C** - 
- **SOCKS5** - 
- **** - 
- **webtitle** - 
- **TXT** - 
- **JSON** - SERVICETarget
- **** - 0
- **** - TXT
- **Redis** - 
- **Windows** - fscan-lite
- **Go 1.20** - 

### 20
- **** - 74-100%
- **** - State
- **** - Web///SSH/ICMP
- **CLI** - 
- **** - AdaptivePoolbenchmark
- **ResultBuffer** - 

### 
- **CI** - golangci-lint v2
- **Issue** - GitHub IssueProject
- **Lint** - revive/errcheck/shadow/staticcheck/gosimple
- **README** - 
- **** - gofmt/goimports

## 

```bash
# C
./fscan -h 192.168.1.1/24

# 
./fscan -h 192.168.1.1 -p 22,80,443,3389

# 
./fscan -h 192.168.1.1/24 -ao

# 
./fscan -h 192.168.1.1/24 -nobr

# Web
./fscan -u http://192.168.1.1

# 
./fscan -local systeminfo

# Hash
./fscan -h 192.168.1.1 -m smb2 -user admin -hash xxxxx

# Redis
./fscan -h 192.168.1.1 -m redis -rf id_rsa.pub
```

## 

```bash
# 
go build -ldflags="-s -w" -trimpath -o fscan main.go

# Web
go build -tags web -ldflags="-s -w" -trimpath -o fscan main.go
```

## 

```bash
# Arch Linux
yay -S fscan-git
```

## 

`fscan.exe -h 192.168.x.x`
![](image/1.png)

![](image/4.png)

`fscan.exe -h 192.168.x.x -rf id_rsa.pub` (Redis)
![](image/2.png)

`fscan.exe -h 192.168.x.x -m ssh -user root -pwd password`
![](image/3.png)

`fscan.exe -h 192.168.x.x -p80 -proxy http://127.0.0.1:8080`
![](image/2020-12-12-13-34-44.png)

`fscan.exe -h 192.168.x.x -p 139 -m netbios`
![](image/netbios.png)

![](image/netbios1.png)

`fscan.exe -h 192.0.0.0/8 -m icmp`
![img.png](image/live.png)

![2.0-1](image/2.0-1.png)

![2.0-2](image/2.0-2.png)

## 

### 
- **** - 
- **** - 
- **** - Bug
- **PR** - 

### 
- 
- 
- APIPOC

### Fscan-lite
- C
- 
- /
- : [fscan-lite](./fscan-lite)

### Fscan-lab
- 
- fscan
- 
- 
- : [fscan-lab](./fscan-lab)

## 

********

## 404StarLink

![](https://github.com/knownsec/404StarLink-Project/raw/master/logo.png)

fscan  [404Team 2.0](https://github.com/knownsec/404StarLink2.0-Galaxy) 

## Star

[![Stargazers over time](https://starchart.cc/shadow1ng/fscan.svg)](https://starchart.cc/shadow1ng/fscan)

## 

[](image/sponsor.png)

## 

- https://github.com/Adminisme/ServerScan
- https://github.com/netxfly/x-crack
- https://github.com/hack2fun/Gscan
- https://github.com/k8gege/LadonGo
- https://github.com/jjf012/gopoc
- https://github.com/chainreactors/gogo
- https://github.com/0x727/FingerprintHub
- https://github.com/killmonday/fscanx
