//go:build (plugin_fileinfo || !plugin_selective) && !no_local

package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// FileInfoPlugin
//
// -
// -
// -
// -
type FileInfoPlugin struct {
	plugins.BasePlugin
}

// NewFileInfoPlugin
func NewFileInfoPlugin() *FileInfoPlugin {
	return &FileInfoPlugin{
		BasePlugin: plugins.NewBasePlugin("fileinfo"),
	}
}

// Scan  -
func (p *FileInfoPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	var foundFiles []string

	//  -
	sensitiveFiles := p.getSensitiveFiles()
	for _, file := range sensitiveFiles {
		if p.fileExists(file) {
			foundFiles = append(foundFiles, file)
			common.LogSuccess(i18n.Tr("fileinfo_sensitive", file))
		}
	}

	//  -
	userFiles := p.searchUserFiles()
	foundFiles = append(foundFiles, userFiles...)

	//
	output := fmt.Sprintf(" -  %d ", len(foundFiles))
	if len(foundFiles) > 0 {
		output += "\n:"
		for _, file := range foundFiles {
			output += "\n  " + file
		}
	}

	return &plugins.Result{
		Success: len(foundFiles) > 0,
		Output:  output,
		Error:   nil,
	}
}

// getSensitiveFiles  -
func (p *FileInfoPlugin) getSensitiveFiles() []string {
	var files []string

	switch runtime.GOOS {
	case "windows":
		files = []string{
			"C:\\boot.ini",
			"C:\\Windows\\System32\\config\\SAM",
			"C:\\Windows\\repair\\sam",
		}

		//
		if homeDir, err := os.UserHomeDir(); err == nil {
			files = append(files, []string{
				filepath.Join(homeDir, ".ssh", "id_rsa"),
				filepath.Join(homeDir, ".aws", "credentials"),
				filepath.Join(homeDir, ".azure", "accessTokens.json"),
			}...)
		}

	case "linux", "darwin":
		files = []string{
			"/etc/passwd",
			"/etc/shadow",
			"/root/.ssh/id_rsa",
			"/root/.ssh/authorized_keys",
			"/root/.bash_history",
			"/etc/nginx/nginx.conf",
			"/etc/apache2/apache2.conf",
		}

		//
		if homeDir, err := os.UserHomeDir(); err == nil {
			files = append(files, []string{
				filepath.Join(homeDir, ".ssh", "id_rsa"),
				filepath.Join(homeDir, ".aws", "credentials"),
				filepath.Join(homeDir, ".bash_history"),
			}...)
		}
	}

	return files
}

// searchUserFiles  -
func (p *FileInfoPlugin) searchUserFiles() []string {
	var foundFiles []string

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return foundFiles
	}

	//  -
	searchDirs := []string{
		filepath.Join(homeDir, "Desktop"),
		filepath.Join(homeDir, "Documents"),
		filepath.Join(homeDir, ".ssh"),
		filepath.Join(homeDir, ".aws"),
	}

	//  -
	keywords := []string{"password", "key", "secret", "token", "credential", "passwd"}

	for _, dir := range searchDirs {
		if !p.dirExists(dir) {
			continue
		}

		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}

			//  -
			if info.IsDir() || info.Size() > 1024*1024 { // 1MB
				return nil
			}

			//
			filename := strings.ToLower(filepath.Base(path))
			for _, keyword := range keywords {
				if strings.Contains(filename, keyword) {
					foundFiles = append(foundFiles, path)
					common.LogSuccess(i18n.Tr("fileinfo_potential", path))
					break
				}
			}

			return nil
		})
	}

	return foundFiles
}

// fileExists
func (p *FileInfoPlugin) fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// dirExists
func (p *FileInfoPlugin) dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func init() {
	RegisterLocalPlugin("fileinfo", func() Plugin {
		return NewFileInfoPlugin()
	})
}
