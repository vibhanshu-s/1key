//go:build !windows

package main

import (
	"errors"

	"1api.local/core/internal/onekey"
)

var errNoStart = errors.New("start it in a terminal: 1key exec --ask --key <name> -- <command>")

func startProject(onekey.Project) error { return errNoStart }
func pickFolder() (string, error)       { return "", errNoStart }
func pickFolderMain([]string) error     { return errNoStart }
