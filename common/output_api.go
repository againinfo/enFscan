package common

/*
output_api.go -

APIoutput
*/

import (
	"fmt"

	"github.com/shadow1ng/fscan/common/output"
)

// ResultOutput
var ResultOutput *output.Manager

// InitOutput
func InitOutput() error {
	fv := GetFlagVars()

	// -no flag
	if fv.DisableSave {
		return nil
	}

	outputFile := fv.Outputfile
	outputFormat := fv.OutputFormat

	if outputFile == "" {
		return fmt.Errorf("output file not specified")
	}

	var format output.Format
	switch outputFormat {
	case "txt":
		format = output.FormatTXT
	case "json":
		format = output.FormatJSON
	case "csv":
		format = output.FormatCSV
	default:
		return fmt.Errorf("invalid output format: %s", outputFormat)
	}

	// txt
	if outputFile == "result.txt" && outputFormat != "txt" {
		outputFile = "result." + outputFormat
	}

	config := output.DefaultManagerConfig(outputFile, format)
	manager, err := output.NewManager(config)
	if err != nil {
		return err
	}
	ResultOutput = manager
	return nil
}

// CloseOutput
func CloseOutput() error {
	if ResultOutput == nil {
		return nil
	}
	return ResultOutput.Close()
}

// SaveResult
func SaveResult(result *output.ScanResult) error {
	if result == nil {
		return nil
	}

	// Web
	NotifyResult(map[string]interface{}{
		"type":    string(result.Type),
		"target":  result.Target,
		"status":  result.Status,
		"time":    result.Time,
		"details": result.Details,
	})

	//
	if GetFlagVars().DisableSave || ResultOutput == nil {
		return nil
	}
	return ResultOutput.SaveResult(result)
}
