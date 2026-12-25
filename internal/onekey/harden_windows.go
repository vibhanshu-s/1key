package onekey

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// KeepForeignCodeOut lets only code that Microsoft signed into this process
// from now on (its own is in its file already): no DLL of another program, for
// example through SetWindowsHookEx, and none from the network or from beside
// 1Key's file. A crash leaves no copy of the memory in an error report.
func KeepForeignCodeOut() error {
	k := windows.NewLazySystemDLL("kernel32.dll")
	set := func(policy uintptr, flags uint32) bool {
		r, _, _ := k.NewProc("SetProcessMitigationPolicy").Call(policy, uintptr(unsafe.Pointer(&flags)), 4)
		return r != 0
	}
	const extensionPoints, signature, imageLoad = 6, 8, 10
	set(extensionPoints, 1)
	set(imageLoad, 1|2|4) // nothing remote, nothing by a low-rights program, System32 first
	const system32 = 0x800
	k.NewProc("SetDefaultDllDirectories").Call(system32)
	const noCritical, noFault, noOpenFile = 1, 2, 0x8000
	k.NewProc("SetErrorMode").Call(noCritical | noFault | noOpenFile)
	const noHeap = 1
	if wer := k.NewProc("WerSetFlags"); wer.Find() == nil {
		wer.Call(noHeap)
	}
	if !set(signature, 1) {
		return errors.New("1Key could not keep other programs' code out, so it did not start")
	}
	return nil
}
