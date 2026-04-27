# FScan 

## 

FScan  `.go` 


1. ****
2. ****  
3. ****
4. **** if/else 

## 

### 

```go
// Plugin  - 
type Plugin interface {
    GetName() string                                        // 
    GetPorts() []int                                       // 
    Scan(ctx context.Context, info *common.HostInfo) *ScanResult  // 
}

// 
type Exploiter interface {
    Exploit(ctx context.Context, info *common.HostInfo, creds Credential, config *common.Config) *ExploitResult
}
```

### 

```go
// ScanResult  - 
type ScanResult struct {
    Success  bool   // 
    Service  string // 
    Username string // 
    Password string //   
    Banner   string // 
    Error    error  // 
}

// ExploitResult 
type ExploitResult struct {
    Success bool   // 
    Output  string // 
    Error   error  // 
}

// Credential 
type Credential struct {
    Username string
    Password string
    KeyData  []byte // SSH
}
```

## 

### 1. MySQL

```go
package plugins

import (
    "context"
    "fmt"
    // 
)

// PluginName
type PluginNamePlugin struct {
    name  string
    ports []int
}

// 
func NewPluginNamePlugin() *PluginNamePlugin {
    return &PluginNamePlugin{
        name:  "plugin_name",
        ports: []int{default_port},
    }
}

// Plugin
func (p *PluginNamePlugin) GetName() string { return p.name }
func (p *PluginNamePlugin) GetPorts() []int { return p.ports }

func (p *PluginNamePlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
    // 
    if common.DisableBrute {
        return p.identifyService(info)
    }

    // 
    credentials := GenerateCredentials("plugin_name")
    
    // 
    for _, cred := range credentials {
        select {
        case <-ctx.Done():
            return &ScanResult{Success: false, Error: ctx.Err()}
        default:
        }

        if p.testCredential(ctx, info, cred) {
            return &ScanResult{
                Success:  true,
                Service:  "plugin_name",
                Username: cred.Username,
                Password: cred.Password,
            }
        }
    }

    return &ScanResult{Success: false, Service: "plugin_name"}
}

// 
func (p *PluginNamePlugin) testCredential(ctx context.Context, info *common.HostInfo, cred Credential) bool {
    // 
    return false
}

// -nobr
func (p *PluginNamePlugin) identifyService(info *common.HostInfo) *ScanResult {
    // 
    return &ScanResult{Success: false, Service: "plugin_name"}
}

// 
func init() {
    RegisterPlugin("plugin_name", func() Plugin {
        return NewPluginNamePlugin()
    })
}
```

### 2. SSH

```go
package plugins

// SSH
type SSHPlugin struct {
    name  string
    ports []int
}

// PluginExploiter
func (p *SSHPlugin) Scan(ctx context.Context, info *common.HostInfo) *ScanResult {
    // 
}

func (p *SSHPlugin) Exploit(ctx context.Context, info *common.HostInfo, creds Credential, config *common.Config) *ExploitResult {
    // SSH
    client, err := p.connectSSH(info, creds)
    if err != nil {
        return &ExploitResult{Success: false, Error: err}
    }
    defer client.Close()

    // 
    output, err := p.executeCommand(client, "whoami")
    return &ExploitResult{
        Success: err == nil,
        Output:  output,
        Error:   err,
    }
}

// 
func (p *SSHPlugin) connectSSH(info *common.HostInfo, creds Credential) (*ssh.Client, error) {
    // SSH
}

func (p *SSHPlugin) executeCommand(client *ssh.Client, cmd string) (string, error) {
    // 
}
```

## 

### 

```
plugins/
├── base.go           # 
├── mysql.go          # MySQL
├── ssh.go            # SSH  
├── redis.go          # Redis
└── README.md         # 
```

### 

- ****`{service_name}.go`
- ****`{ServiceName}Plugin`
- ****`New{ServiceName}Plugin()`
- ****

### 

1. ****Context
2. **** `common.LogSuccess` `common.LogDebug`
3. **** `GenerateCredentials(service_name)` 
4. **** defer 

### 



1. ****`common.DisableBrute = false`
2. ****`common.DisableBrute = true`
3. **Context** `ctx.Done()`
4. **** `common.Socks5Proxy` 

## 

### 

1. **** connector.go 
2. **** plugin.go 
3. **** exploiter.go
4. ****

### Legacy

1. ****
2. ****Plugin  
3. ****
4. ****

## 

1. ****
2. ****
3. ****Context
4. ****

## 

 `mysql.go` 
 `ssh.go` 

---

****