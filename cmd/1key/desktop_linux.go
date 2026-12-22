//go:build linux

package main

// hasDesktop: 1Key for Linux works in the terminal only: no window, and no
// private browser for signing in to websites (docs/LINUX.md).
const hasDesktop = false

const dataHelp = `Data lives in ~/.local/share/1key and settings in ~/.config/1key (XDG folders are
respected; ONEKEY_HOME puts both in one folder of your choice).`
