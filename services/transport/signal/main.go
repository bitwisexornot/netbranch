package main

import (
	"github.com/bitwisexornot/netbranch/services/transport/signal/cmd"
	"os"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
