package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"sni-spoofing-go/helper"
	"sni-spoofing-go/privilege"
)

func runHelperMode() {
	fs := flag.NewFlagSet("helper", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var listen, token, tokenFile, guiEvent string
	var parentPID int
	fs.StringVar(&listen, "listen", "", "TCP listen address")
	fs.StringVar(&token, "token", "", "auth token (deprecated; prefer -token-file)")
	fs.StringVar(&tokenFile, "token-file", "", "path to 0600 file containing auth token")
	fs.IntVar(&parentPID, "parent-pid", 0, "GUI process id to watch")
	fs.StringVar(&guiEvent, "gui-event", "", "named event held open by the GUI")
	if err := fs.Parse(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "helper flags:", err)
		os.Exit(2)
	}
	if ok, err := privilege.IsElevated(); err != nil || !ok {
		fmt.Fprintf(os.Stderr, "helper requires elevated privileges; please %s.\n", privilege.Hint())
		os.Exit(1)
	}
	if token == "" && tokenFile != "" {
		fi, err := os.Lstat(tokenFile)
		if err != nil || !fi.Mode().IsRegular() {
			fmt.Fprintln(os.Stderr, "helper token-file must be a regular file")
			os.Exit(2)
		}
		b, err := os.ReadFile(tokenFile)
		_ = os.Remove(tokenFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "helper read token-file:", err)
			os.Exit(2)
		}
		token = strings.TrimSpace(string(b))
	}
	if listen == "" || token == "" {
		fmt.Fprintln(os.Stderr, "helper mode requires -listen ADDR and -token-file PATH (or -token TOKEN)")
		os.Exit(2)
	}
	helper.LogHelperStartup(listen, parentPID, guiEvent, os.Args)
	if err := helper.RunServer(listen, token, parentPID, guiEvent); err != nil {
		helper.LogHelperError("helper exit: %v", err)
		fmt.Fprintln(os.Stderr, "helper:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func isHelperMode(args []string) bool {
	for _, a := range args[1:] {
		if a == "-helper" {
			return true
		}
	}
	return false
}
