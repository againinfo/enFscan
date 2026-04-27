package output

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ScanResult
type ScanResult struct {
	Time    time.Time              `json:"time"`    //
	Type    ResultType             `json:"type"`    //
	Target  string                 `json:"target"`  // (IP//URL)
	Status  string                 `json:"status"`  //
	Details map[string]interface{} `json:"details"` //
}

// FormatDetails Detailskey
func (r *ScanResult) FormatDetails(separator, kvFormat string) string {
	if len(r.Details) == 0 {
		return ""
	}

	keys := make([]string, 0, len(r.Details))
	for key := range r.Details {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	pairs := make([]string, 0, len(keys))
	for _, key := range keys {
		pairs = append(pairs, fmt.Sprintf(kvFormat, key, r.Details[key]))
	}
	return strings.Join(pairs, separator)
}

// Writer
type Writer interface {
	Write(result *ScanResult) error
	WriteHeader() error
	Flush() error
	Close() error
	GetFormat() Format
}

// ManagerConfig
type ManagerConfig struct {
	OutputPath string `json:"output_path"` //
	Format     Format `json:"format"`      //
}

// DefaultManagerConfig
func DefaultManagerConfig(outputPath string, format Format) *ManagerConfig {
	return &ManagerConfig{
		OutputPath: outputPath,
		Format:     format,
	}
}
