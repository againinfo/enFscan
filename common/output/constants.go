package output

import (
	"os"
)

// =============================================================================
//
// =============================================================================

// Format
type Format string

const (
	// FormatTXT
	FormatTXT Format = "txt"
	// FormatJSON JSON
	FormatJSON Format = "json"
	// FormatCSV CSV
	FormatCSV Format = "csv"
)

// =============================================================================
//
// =============================================================================

// ResultType
type ResultType string

const (
	// TypeHost
	TypeHost ResultType = "HOST"
	// TypePort
	TypePort ResultType = "PORT"
	// TypeService
	TypeService ResultType = "SERVICE"
	// TypeVuln
	TypeVuln ResultType = "VULN"
)

// =============================================================================
//
// =============================================================================

const (
	// DefaultFilePermissions
	DefaultFilePermissions = 0644
	// DefaultDirPermissions
	DefaultDirPermissions = 0755

	// DefaultFileFlags
	DefaultFileFlags = os.O_CREATE | os.O_WRONLY | os.O_APPEND

	// JSONIndentPrefix JSON
	JSONIndentPrefix = ""
	// JSONIndentString JSON
	JSONIndentString = "  "
)
