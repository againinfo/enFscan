//go:build !web

package web

import "errors"

// ErrWebNotSupported WebWeb
var ErrWebNotSupported = errors.New("web mode not supported in this build, rebuild with: go build -tags web")

// StartServer Web
func StartServer(port int) error {
	return ErrWebNotSupported
}
