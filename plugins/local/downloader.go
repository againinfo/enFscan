//go:build (plugin_downloader || !plugin_selective) && !no_local

package local

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// DownloaderPlugin
//
// -
// -
// -
type DownloaderPlugin struct {
	plugins.BasePlugin
}

// NewDownloaderPlugin
func NewDownloaderPlugin() *DownloaderPlugin {
	return &DownloaderPlugin{
		BasePlugin: plugins.NewBasePlugin("downloader"),
	}
}

// Scan  -
func (p *DownloaderPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	var output strings.Builder

	// config
	downloadURL := config.LocalExploit.DownloadURL
	savePath := config.LocalExploit.DownloadSavePath
	downloadTimeout := 30 * time.Second
	maxFileSize := int64(100 * 1024 * 1024) // 100MB

	output.WriteString("===  ===\n")

	//
	if err := p.validateParameters(downloadURL, &savePath); err != nil {
		output.WriteString(fmt.Sprintf(": %v\n", err))
		return &plugins.Result{
			Success: false,
			Output:  output.String(),
			Error:   err,
		}
	}

	output.WriteString(fmt.Sprintf("URL: %s\n", downloadURL))
	output.WriteString(fmt.Sprintf(": %s\n", savePath))
	output.WriteString(fmt.Sprintf(": %s\n\n", runtime.GOOS))

	//
	if err := p.checkSavePathPermissions(&savePath); err != nil {
		output.WriteString(fmt.Sprintf(": %v\n", err))
		return &plugins.Result{
			Success: false,
			Output:  output.String(),
			Error:   err,
		}
	}

	//
	downloadInfo, err := p.downloadFile(ctx, downloadURL, savePath, downloadTimeout, maxFileSize)
	if err != nil {
		output.WriteString(fmt.Sprintf(": %v\n", err))
		return &plugins.Result{
			Success: false,
			Output:  output.String(),
			Error:   err,
		}
	}

	//
	output.WriteString("✓ !\n")
	output.WriteString(fmt.Sprintf(": %v bytes\n", downloadInfo["file_size"]))
	if contentType, ok := downloadInfo["content_type"]; ok && contentType != "" {
		output.WriteString(fmt.Sprintf(": %v\n", contentType))
	}
	output.WriteString(fmt.Sprintf(": %v\n", downloadInfo["download_time"]))

	common.LogSuccess(i18n.Tr("downloader_success",
		downloadURL, savePath, downloadInfo["file_size"]))

	return &plugins.Result{
		Success: true,
		Type:    plugins.ResultTypeService,
		Output:  output.String(),
		Error:   nil,
	}
}

// validateParameters
func (p *DownloaderPlugin) validateParameters(downloadURL string, savePath *string) error {
	if downloadURL == "" {
		return fmt.Errorf("URL -download-url ")
	}

	// URL
	if !strings.HasPrefix(strings.ToLower(downloadURL), "http://") &&
		!strings.HasPrefix(strings.ToLower(downloadURL), "https://") {
		return fmt.Errorf("URL http://  https:// ")
	}

	// URL
	if *savePath == "" {
		filename := p.extractFilenameFromURL(downloadURL)
		if filename == "" {
			filename = "downloaded_file"
		}
		*savePath = filename
	}

	return nil
}

// extractFilenameFromURL URL
func (p *DownloaderPlugin) extractFilenameFromURL(url string) string {
	//
	if idx := strings.Index(url, "?"); idx != -1 {
		url = url[:idx]
	}

	//
	parts := strings.Split(url, "/")
	if len(parts) > 0 {
		filename := parts[len(parts)-1]
		if filename != "" && !strings.Contains(filename, "=") {
			return filename
		}
	}

	return ""
}

// checkSavePathPermissions
func (p *DownloaderPlugin) checkSavePathPermissions(savePath *string) error {
	//
	saveDir := filepath.Dir(*savePath)
	if saveDir == "." || saveDir == "" {
		//
		var err error
		saveDir, err = os.Getwd()
		if err != nil {
			return fmt.Errorf(": %w", err)
		}
		*savePath = filepath.Join(saveDir, filepath.Base(*savePath))
	}

	//
	if err := os.MkdirAll(saveDir, 0755); err != nil {
		return fmt.Errorf(": %w", err)
	}

	//
	testFile := filepath.Join(saveDir, ".fscan_write_test")
	file, err := os.Create(testFile)
	if err != nil {
		return fmt.Errorf(": %w", err)
	}
	_ = file.Close() // Close
	_ = os.Remove(testFile)

	return nil
}

// downloadFile
func (p *DownloaderPlugin) downloadFile(ctx context.Context, downloadURL, savePath string, downloadTimeout time.Duration, maxFileSize int64) (map[string]interface{}, error) {
	startTime := time.Now()

	// HTTP
	client := &http.Client{
		Timeout: downloadTimeout,
	}

	//
	req, err := http.NewRequestWithContext(ctx, "GET", downloadURL, nil)
	if err != nil {
		return nil, fmt.Errorf("HTTP: %w", err)
	}

	// User-Agent
	req.Header.Set("User-Agent", "fscan-downloader/1.0")

	//
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // HTTPClose

	// HTTP
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP: %d %s", resp.StatusCode, resp.Status)
	}

	//
	contentLength := resp.ContentLength
	if contentLength > maxFileSize {
		return nil, fmt.Errorf(" (%d bytes) (%d bytes)",
			contentLength, maxFileSize)
	}

	//
	outFile, err := os.Create(savePath)
	if err != nil {
		return nil, fmt.Errorf(": %w", err)
	}
	defer func() { _ = outFile.Close() }() // Close

	// Reader
	limitedReader := io.LimitReader(resp.Body, maxFileSize)

	//
	written, err := io.Copy(outFile, limitedReader)
	if err != nil {
		//
		_ = os.Remove(savePath) // Remove
		return nil, fmt.Errorf(": %w", err)
	}

	downloadTime := time.Since(startTime)

	//
	downloadInfo := map[string]interface{}{
		"save_path":     savePath,
		"file_size":     written,
		"content_type":  resp.Header.Get("Content-Type"),
		"download_time": downloadTime,
	}

	return downloadInfo, nil
}

func init() {
	RegisterLocalPlugin("downloader", func() Plugin {
		return NewDownloaderPlugin()
	})
}
