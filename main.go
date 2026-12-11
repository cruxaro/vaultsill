package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
)

const version = "0.1.0"

func usage(w io.Writer) {
	fmt.Fprintln(w, `Vaultsill verifies and rehearses local snapshots.

  vaultsill init VAULT
  vaultsill capture --vault VAULT --source DIRECTORY SNAPSHOT
  vaultsill audit --vault VAULT [--rehearse] [--scratch DIRECTORY] [SNAPSHOT]
  vaultsill restore --vault VAULT [--scratch DIRECTORY] SNAPSHOT
  vaultsill version

Audit writes a JSON report. Restore prints its new directory after readback.`)
}

func run(args []string, out, diagnostics io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(diagnostics, err); return 2 }
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		usage(out)
		return 0
	}
	command := args[0]
	if command == "version" && len(args) == 1 {
		fmt.Fprintln(out, "vaultsill "+version)
		return 0
	}
	if command == "init" && len(args) == 2 {
		if err := initVault(args[1]); err != nil {
			return fail(err)
		}
		return 0
	}
	if command != "capture" && command != "audit" && command != "restore" {
		usage(diagnostics)
		return 2
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	flags.Usage = func() { usage(diagnostics) }
	location := flags.String("vault", "", "repository directory")
	var source, scratch string
	var rehearse bool
	if command == "capture" {
		flags.StringVar(&source, "source", "", "settled directory to capture")
	} else {
		flags.StringVar(&scratch, "scratch", "", "parent for new isolated directories")
		if command == "audit" {
			flags.BoolVar(&rehearse, "rehearse", false, "materialize and check each eligible snapshot")
		}
	}
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *location == "" || flags.NArg() > 1 || command != "audit" && flags.NArg() != 1 || command == "capture" && source == "" {
		usage(diagnostics)
		return 2
	}
	v, err := openVault(*location)
	if err != nil {
		return fail(err)
	}
	defer v.close()
	switch command {
	case "capture":
		if err := v.capture(source, *location, flags.Arg(0)); err != nil {
			return fail(err)
		}
	case "restore":
		s, err := v.load(flags.Arg(0))
		if err != nil {
			return fail(err)
		}
		dst, err := v.restore(s, scratch, true)
		if err != nil {
			return fail(err)
		}
		if _, err := fmt.Fprintln(out, dst); err != nil {
			return fail(err)
		}
	case "audit":
		var ids []string
		if flags.NArg() == 1 {
			ids = []string{flags.Arg(0)}
		} else {
			ids, err = v.ids()
			if err != nil {
				return fail(err)
			}
		}
		report, err := v.audit(ids, rehearse, scratch)
		if err != nil {
			return fail(err)
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return fail(err)
		}
		for _, s := range report.Snapshots {
			if s.Status == "blocked" {
				return 1
			}
		}
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
