package common

import "sync"

// ResultCallback
type ResultCallback func(result interface{})

var (
	resultCallback ResultCallback
	callbackMu     sync.RWMutex
)

// SetResultCallback Web
func SetResultCallback(cb ResultCallback) {
	callbackMu.Lock()
	defer callbackMu.Unlock()
	resultCallback = cb
}

// NotifyResult
func NotifyResult(result interface{}) {
	callbackMu.RLock()
	cb := resultCallback
	callbackMu.RUnlock()

	if cb != nil {
		cb(result)
	}
}

// ClearResultCallback
func ClearResultCallback() {
	callbackMu.Lock()
	defer callbackMu.Unlock()
	resultCallback = nil
}
