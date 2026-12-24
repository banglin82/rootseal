package main

import (
	"fmt"
	"log"
	"os"

	"rootseal/internal/agentcli"
)

// Set at build time with -ldflags "-X main.version=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Printf("rootseal %s (commit %s, built %s)\n", version, commit, date)
			return
		}
	}

	if err := agentcli.Run(os.Args); err != nil {
		log.Fatalf("Command failed: %v", err)
	}
}
