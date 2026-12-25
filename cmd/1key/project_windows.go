package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/onekey"
)

// startProject runs `1key exec --ask` in a console window of its own. It asks
// like any other start: pressing Start alone allows nothing.
func startProject(p onekey.Project) error {
	exe, err := os.Executable()
	if err != nil {
		return errors.New("could not find 1Key's own file")
	}
	args := []string{"exec", "--ask", "--hold"}
	for _, k := range p.Keys {
		args = append(args, "--key", k)
	}
	if err := browser.StartConsole(exe, append(append(args, "--"), p.Command...), p.Folder, filepath.Base(p.Folder)+" - 1Key", headless(), theirEnv); err != nil {
		return errors.New("the project could not be started")
	}
	return nil
}

// pickFolder shows the folder window of Windows in a process of its own:
// Windows loads other programs' code into such windows.
func pickFolder() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	p, r, w, err := browser.StartPrivate(exe, func(_, out uintptr) []string {
		return []string{"pick-folder", strconv.FormatUint(uint64(out), 10)}
	}, false, false)
	if err != nil {
		return "", err
	}
	defer w.Close()
	defer r.Close()
	b, rerr := io.ReadAll(io.LimitReader(r, 1<<16))
	if err := errors.Join(rerr, p.Wait()); err != nil {
		return "", err
	}
	if len(b) == 0 || b[0] != '+' {
		return "", errors.New("no folder window")
	}
	return string(b[1:]), nil
}

type browseInfo struct {
	owner, root      uintptr
	name, title      *uint16
	flags            uint32
	callback, lparam uintptr
	image            int32
}

// pickFolderMain writes "+" and the folder, if one was chosen, to the pipe.
func pickFolderMain(args []string) error {
	if len(args) != 1 {
		return errors.New("only the 1Key app starts this")
	}
	h, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		return errors.New("only the 1Key app starts this")
	}
	out := os.NewFile(uintptr(h), "out")
	defer out.Close()
	runtime.LockOSThread()
	user, shell, ole := windows.NewLazySystemDLL("user32.dll"), windows.NewLazySystemDLL("shell32.dll"), windows.NewLazySystemDLL("ole32.dll")
	ole.NewProc("OleInitialize").Call(0)
	title, _ := windows.UTF16PtrFromString("Choose the folder of your project")
	const (
		onlyFolders, newStyle, noNetwork = 0x1, 0x40, 0x2
		opened                           = 1 // BFFM_INITIALIZED
	)
	name := make([]uint16, windows.MAX_PATH)
	bi := browseInfo{name: &name[0], title: title, flags: onlyFolders | newStyle | noNetwork,
		callback: windows.NewCallback(func(hwnd, msg, _, _ uintptr) uintptr {
			if uint32(msg) == opened { // on top of the 1Key window, which cannot own it
				user.NewProc("SetWindowPos").Call(hwnd, ^uintptr(0), 0, 0, 0, 0, 0x3)
				user.NewProc("SetForegroundWindow").Call(hwnd)
			}
			return 0
		})}
	list, _, _ := shell.NewProc("SHBrowseForFolderW").Call(uintptr(unsafe.Pointer(&bi)))
	runtime.KeepAlive(name)
	if list == 0 {
		_, err = out.WriteString("+")
		return err
	}
	defer ole.NewProc("CoTaskMemFree").Call(list)
	path := make([]uint16, 4096)
	if ok, _, _ := shell.NewProc("SHGetPathFromIDListEx").Call(list, uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)), 0); ok == 0 {
		return errors.New("that is not a folder on this computer")
	}
	_, err = out.WriteString("+" + windows.UTF16ToString(path))
	return err
}
