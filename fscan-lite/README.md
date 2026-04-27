# fscan-lite

TCP

## 

****

-  Windows 98  Windows 11
-  Ubuntu 8.04   
-  C89 
- 
-  < 1MB

## 

- ✅ TCP
- ✅  (1-65535, 80,443)
- ✅ 
- ✅ 
- ✅ 

## 

### Linux/Unix

```bash
# 
make

# 
make static

# 
make small
```

### Windows

```bash
# MinGW 
mingw32-make -f Makefile

# MSVC
cl /TC src/*.c /Febin/fscan-lite.exe ws2_32.lib
```

## 

```bash
# 
./bin/fscan-lite -h 192.168.1.1 -p 22,80,443

# 
./bin/fscan-lite -h 10.0.0.1 -p 1-1000

# 
./bin/fscan-lite -h 192.168.1.100 -p 80,443 -t 2
```

## 

|  |  |  |
|------|------|------|
| -h HOST | IP | -h 192.168.1.1 |
| -p PORTS |  | -p 80,443,8000-8080 |
| -t TIMEOUT |  | -t 3 |
| --help |  | --help |
| --version |  | --version |

## 

|  |  |  |
|------|------|------|
| fscan (Go) | ~30MB |  |
| fscan-lite | ~900KB |  |
| fscan-lite (strip) | ~700KB |  |

## 

### Linux 
- ✅ Ubuntu 8.04 - 24.04
- ✅ CentOS 5 - 9  
- ✅ Debian 5 - 12
- ✅ RHEL 5 - 9

### Windows 
- ✅ Windows 98 SE
- ✅ Windows XP
- ✅ Windows 7/8/10/11
- ✅ Windows Server 2003-2022

## 

- ****: C89 ()
- ****: socket API
- ****: GCC/MSVC/Clang
- ****: 
- ****: < 1MB 

## 

|  | fscan | fscan-lite |
|------|-------|------------|
|  | ~50ms | ~5ms |
|  | ~20MB | ~2MB |
|  | 1000 ports/s | 1000 ports/s |
|  |  | 25 |

## 

```bash
# 
make info

# 
make help
```

## 

 fscan 

---

****: 