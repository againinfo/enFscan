package WebScan

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/config"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/webscan/lib"
)

const (
	protocolHTTP     = "http://"
	protocolHTTPS    = "https://"
	yamlExt          = ".yaml"
	ymlExt           = ".yml"
	defaultTimeout   = 30 * time.Second
	concurrencyLimit = 10 // POC
)

var (
	ErrInvalidURL    = errors.New("URL")
	ErrEmptyTarget   = errors.New("URL")
	ErrPocNotFound   = errors.New("POC")
	ErrPocLoadFailed = errors.New("POC")
)

//go:embed pocs
var pocsFS embed.FS
var (
	once          sync.Once
	allPocs       []*lib.Poc
	cachedPocPath string // POCinitPocs
)

// WebScan Web
func WebScan(info *common.HostInfo, cfg *common.Config) {
	// POCCEL
	lib.InitPOCConfig(cfg.DNSLog)

	// POCinitPocs
	cachedPocPath = cfg.POC.PocPath

	// POC
	once.Do(initPocs)

	//
	if info == nil {
		common.LogError(i18n.GetText("invalid_scan_target"))
		return
	}

	if len(allPocs) == 0 {
		common.LogError(i18n.GetText("poc_load_failed"))
		return
	}

	// URL
	target, err := buildTargetURL(info)
	if err != nil {
		common.LogError(i18n.Tr("webscan_target_url_failed", err))
		return
	}

	//
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()

	// POC
	if cfg.POC.PocName == "" && len(info.Info) == 0 {
		// POC
		executePOCs(ctx, config.PocInfo{Target: target}, cfg)
	} else if len(info.Info) > 0 {
		// POC
		scanByFingerprints(ctx, target, info.Info, cfg)
	} else if cfg.POC.PocName != "" {
		// POC
		executePOCs(ctx, config.PocInfo{Target: target, PocName: cfg.POC.PocName}, cfg)
	}
}

// buildTargetURL URL
func buildTargetURL(info *common.HostInfo) (string, error) {
	// URL
	if info.URL == "" {
		info.URL = fmt.Sprintf("%s%s:%d", protocolHTTP, info.Host, info.Port)
	} else if !hasProtocolPrefix(info.URL) {
		info.URL = protocolHTTP + info.URL
	}

	// URL
	parsedURL, err := url.Parse(info.URL)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}

	return fmt.Sprintf("%s://%s", parsedURL.Scheme, parsedURL.Host), nil
}

// hasProtocolPrefix URL
func hasProtocolPrefix(urlStr string) bool {
	return strings.HasPrefix(urlStr, protocolHTTP) || strings.HasPrefix(urlStr, protocolHTTPS)
}

// scanByFingerprints POC
func scanByFingerprints(ctx context.Context, target string, fingerprints []string, cfg *common.Config) {
	for _, fingerprint := range fingerprints {
		if fingerprint == "" {
			continue
		}

		pocName := lib.CheckInfoPoc(fingerprint)
		if pocName == "" {
			continue
		}

		executePOCs(ctx, config.PocInfo{Target: target, PocName: pocName}, cfg)
	}
}

// executePOCs POC
func executePOCs(ctx context.Context, pocInfo config.PocInfo, cfg *common.Config) {
	//
	if pocInfo.Target == "" {
		common.LogError(ErrEmptyTarget.Error())
		return
	}

	// URL
	if !hasProtocolPrefix(pocInfo.Target) {
		pocInfo.Target = protocolHTTP + pocInfo.Target
	}

	// URL
	_, err := url.Parse(pocInfo.Target)
	if err != nil {
		common.LogError(i18n.Tr("webscan_invalid_url", ErrInvalidURL, pocInfo.Target, err))
		return
	}

	//
	req, err := createBaseRequest(ctx, pocInfo.Target, cfg)
	if err != nil {
		common.LogError(i18n.Tr("webscan_request_create_failed", err))
		return
	}

	// POC
	matchedPocs := filterPocs(pocInfo.PocName)
	if len(matchedPocs) == 0 {
		common.LogDebug(fmt.Sprintf("%v: %s", ErrPocNotFound, pocInfo.PocName))
		return
	}

	// POC
	pocCtx := &lib.POCContext{
		DNSLog:  cfg.DNSLog,
		POCFull: cfg.POC.Full,
	}

	// POC
	lib.CheckMultiPoc(req, matchedPocs, cfg.POC.Num, pocCtx)
}

// createBaseRequest HTTP
func createBaseRequest(ctx context.Context, target string, cfg *common.Config) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return nil, err
	}

	//
	req.Header.Set("User-agent", cfg.HTTP.UserAgent)
	req.Header.Set("Accept", cfg.HTTP.Accept)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	if cfg.HTTP.Cookie != "" {
		req.Header.Set("Cookie", cfg.HTTP.Cookie)
	}

	return req, nil
}

// initPocs POC
// cachedPocPath
func initPocs() {
	// POC100-500
	allPocs = make([]*lib.Poc, 0, 256)

	if cachedPocPath == "" {
		loadEmbeddedPocs()
	} else {
		loadExternalPocs(cachedPocPath)
	}
}

// loadEmbeddedPocs POC
func loadEmbeddedPocs() {
	entries, err := pocsFS.ReadDir("pocs")
	if err != nil {
		common.LogError(i18n.Tr("webscan_builtin_poc_failed", err))
		return
	}

	// POC
	var pocFiles []string
	for _, entry := range entries {
		if isPocFile(entry.Name()) {
			pocFiles = append(pocFiles, entry.Name())
		}
	}

	// POC
	loadPocsConcurrently(pocFiles, true, "")
}

// loadExternalPocs POC
func loadExternalPocs(pocPath string) {
	if !directoryExists(pocPath) {
		common.LogError(i18n.Tr("webscan_poc_dir_not_exist", pocPath))
		return
	}

	// POC
	var pocFiles []string
	err := filepath.Walk(pocPath, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}

		if isPocFile(info.Name()) {
			pocFiles = append(pocFiles, path)
		}
		return nil
	})

	if err != nil {
		common.LogError(i18n.Tr("webscan_poc_dir_walk_failed", err))
		return
	}

	// POC
	loadPocsConcurrently(pocFiles, false, pocPath)
}

// loadPocsConcurrently POC
func loadPocsConcurrently(pocFiles []string, isEmbedded bool, pocPath string) {
	pocCount := len(pocFiles)
	if pocCount == 0 {
		return
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var successCount, failCount int

	//
	semaphore := make(chan struct{}, concurrencyLimit)

	for _, file := range pocFiles {
		wg.Add(1)
		semaphore <- struct{}{} //

		go func(filename string) {
			defer func() {
				<-semaphore //
				wg.Done()
			}()

			var poc *lib.Poc
			var err error

			// POC
			if isEmbedded {
				poc, err = lib.LoadPoc(filename, pocsFS)
			} else {
				poc, err = lib.LoadPocbyPath(filename)
			}

			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				failCount++
				return
			}

			if poc != nil {
				allPocs = append(allPocs, poc)
				successCount++
			}
		}(file)
	}

	wg.Wait()
	common.LogInfo(i18n.Tr("poc_load_complete", pocCount, successCount, failCount))
}

// directoryExists
func directoryExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// isPocFile POC
func isPocFile(filename string) bool {
	lowerName := strings.ToLower(filename)
	return strings.HasSuffix(lowerName, yamlExt) || strings.HasSuffix(lowerName, ymlExt)
}

// filterPocs POC
func filterPocs(pocName string) []*lib.Poc {
	if pocName == "" {
		return allPocs
	}

	//
	searchName := strings.ToLower(pocName)

	var matchedPocs []*lib.Poc
	for _, poc := range allPocs {
		if poc != nil && strings.Contains(strings.ToLower(poc.Name), searchName) {
			matchedPocs = append(matchedPocs, poc)
		}
	}

	return matchedPocs
}
