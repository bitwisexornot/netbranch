// main_linux.go|client/cmd/mesh-agent/main_linux.go|rev 5.0.0
//go:build linux && !android

package main

import (
	"context"
	"flag"
	"fmt"
	v6 "github.com/bitwisexornot/netbranch/client/internal/meshagent/v6"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bitwisexornot/netbranch/client/internal/meshagent"
)

func main() {
	config := flag.String("config", "", "absolute path to station-agent.toml, human-client.toml or machine-client.toml")
	action := flag.String("action", "run", "init, public, attest, run, status, pins, login, renew, connect, recover, disconnect or logout")
	confirm := flag.String("confirm", "", "exact SHA-256 selection printed by -action pins for attended login, renewal, reconnect or logout")
	expected := flag.String("if-grant", "", "require this current grant SHA-256 for a confirmed renewal, reconnect or logout")
	flag.Parse()
	if flag.NArg() != 0 || *config == "" {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var err error
	if strings.HasSuffix(*action, "-v6") {
		if *confirm != "" || *expected != "" {
			flag.Usage()
			os.Exit(2)
		}
		err = v6.Execute(ctx, *config, *action, os.Stdout)
	} else {
		err = meshagent.Execute(ctx, *config, *action, *confirm, *expected, os.Stdin, os.Stdout)
	}
	cancel()
	if err != nil {
		// Never echo submitted bearer material, request bodies or credentials.
		fmt.Fprintln(os.Stderr, "NetBranch mesh operation failed:", err)
		os.Exit(1)
	}
}
