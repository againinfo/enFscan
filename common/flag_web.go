//go:build web

package common

import "flag"

// WebMode Web
var WebMode bool

// WebPort Web
var WebPort int

func init() {
	flag.BoolVar(&WebMode, "web", false, "Web (Start Web UI)")
	flag.IntVar(&WebPort, "webport", 10240, "Web (Web server port)")
}
