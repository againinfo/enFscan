# fscan 

## 

fscan[FingerprintHub](https://github.com/0x727/FingerprintHub)Web******12.5**

## 

###  ()
- ****: 242 (RuleDatas)
- **MD5**: 30 (Md5Datas)
- ****: OA/WAF
- ****: `rules.go` ()

###  ()
- ****: 3,139
- ****: FingerprintHub v4.0
- ****: 
- ****: `web_fingerprint_v4.json` (1.3MB)

### 
```
:  272
:  3,139
─────────────────
:      3,411
:  12.5x
```

---

## 

### 

```
┌─────────────────────────────────────┐
│  fingerprint_scanner.go             │
│  InfoCheck()                 │
└─────────────────────────────────────┘
            │
            ├─> 
            │   ├─ matchByRegex()  (242)
            │   └─ matchByMd5()     (30)
            │
            └─> 
                └─ MatchEnhancedFingerprints() (3139)
                    ├─ matchWords()    ()
                    ├─ matchRegex()    ()
                    └─ matchFavicon()  (icon hash)
```

### 

#### 1. matcher
```go
matcher:
- word:      ()
- regex:    
- favicon:  hash
```

#### 2. Condition
```go
- or:   ()
- and: 
```

#### 3. Part
```go
- body:     ()
- header:  
```

#### 4. 
- ****: 
- **Lazy**: JSON
- **Embed**: ,

---

## 

### 
```go
import "github.com/shadow1ng/fscan/webscan/fingerprint"

// 
body := []byte("<html>...</html>")
headers := "Server: nginx/1.18.0"

//  favicon hash mmh3  MD5 
faviconData := []byte{...} //  /favicon.ico 
favicon := fingerprint.CalculateFaviconHashes(faviconData)

matched := fingerprint.MatchEnhancedFingerprints(body, headers, favicon)
// : ["nginx", "wordpress", ...]
```

### 

**WordPress**:
```json
{
  "id": "wordpress",
  "info": {
    "name": "wordpress",
    "tags": "detect,tech,wordpress"
  },
  "http": [{
    "matchers": [{
      "type": "word",
      "words": [
        "/wp-content/themes/",
        "/wp-includes/"
      ],
      "case-insensitive": true
    }]
  }]
}
```

**OA** (AND):
```json
{
  "id": "zentao",
  "http": [{
    "matchers": [{
      "type": "word",
      "words": [
        "/zentao/theme",
        "zentaosid"
      ],
      "condition": "and"
    }]
  }]
}
```

**Favicon Hash**:
```json
{
  "id": "openemr",
  "http": [{
    "matchers": [{
      "type": "favicon",
      "hash": ["1971268439"]
    }]
  }]
}
```

---

## 

### 
```bash
$ go run test_enhanced_fingerprint.go

✅ 

1 - WordPress:
  : [wordpress]
  ✅ WordPress

2 - Nginx:
  : [nginx]
  ✅ Nginx

3 - OA:
  : [zentao-system zentao]
  ✅ 
```

---

## 

|  |  |  |
|------|------|------|
| `web_fingerprint_v4.json` | 1.3MB | FingerprintHub |
| `enhanced.go` | ~7KB |  |
| `rules.go` | ~150KB | () |
| `fingerprint_scanner.go` | ~3KB | () |

---

## 

### 
- ****: ~30MB
- ****: ~57MB (+27MB)
- ****: embed1.3MB JSON + 

### 
- ****:  +2MB (JSON)
- ****: 
- ****: 

---

## 

|  |  |  |
|------|-----------|-----------|
| **** | 272 | 3,139 |
| **** |  | FingerprintHub |
| **** | Go | JSON |
| **** |  |  |
| **** | OA/WAF |  |
| **Favicon** | ❌ | ✅ |
| **** | ❌ | ✅ () |
| **Condition** |  | AND/OR |
| **Part** |  |  |

---

## 

### 
- [x] Faviconhash ✅
- [x] mmh3favicon hash ✅
- [x] ~267μs/3000+✅
- [x] Version extractor✅
- [x] favicon > regex > word✅

### 
- [ ] JSON

### 
- [ ] matcher (status, size, binary)
- [ ] 
- [ ] CPE

---

## 

- [FingerprintHub GitHub](https://github.com/0x727/FingerprintHub)
- [Observer Ward](https://github.com/emo-crab/observer_ward)
- [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates)

---

## License

FingerprintHub,License
