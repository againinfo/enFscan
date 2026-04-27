//go:build windows

package common

import (
	"os"

	"golang.org/x/sys/windows"
)

// init  Windows  ANSI
func init() {
	enableVirtualTerminalProcessing()
}

// enableVirtualTerminalProcessing  Windows
//
//	Windows  ANSI  \r, \033[2K
func enableVirtualTerminalProcessing() {
	handle := windows.Handle(os.Stdout.Fd())

	var mode uint32
	_ = windows.GetConsoleMode(handle, &mode)
	_ = windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
}
