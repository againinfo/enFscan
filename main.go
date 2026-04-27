package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/debug"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/core"
	"github.com/shadow1ng/fscan/web"

	//
	_ "github.com/shadow1ng/fscan/plugins/local"
	_ "github.com/shadow1ng/fscan/plugins/services"
	_ "github.com/shadow1ng/fscan/plugins/web"
)

func main() {
	//  pprof
	debug.Start()
	defer debug.Stop()

	//
	var info common.HostInfo
	if err := common.Flag(&info); err != nil {
		if err == common.ErrShowHelp {
			os.Exit(0) //
		}
		common.LogError(i18n.Tr("param_error", err))
		os.Exit(1)
	}

	// WebWeb
	if common.WebMode {
		if err := web.StartServer(common.WebPort); err != nil {
			common.LogError(err.Error())
			os.Exit(1)
		}
		return
	}

	//
	if err := common.ValidateExclusiveParams(&info); err != nil {
		common.LogError(i18n.Tr("error_generic", err))
		os.Exit(1)
	}

	//  →  →
	result, err := common.Initialize(&info)
	if err != nil {
		common.LogError(i18n.Tr("init_failed", err))
		os.Exit(1)
	}

	//  Ctrl+C
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		common.LogInfo(i18n.GetText("received_exit_signal"))
		_ = common.Cleanup() //
		os.Exit(130)         // 128 + SIGINT(2) = 130
	}()
	defer func() { _ = common.Cleanup() }()

	//
	core.RunScan(*result.Info, result.Config, result.State)
}
