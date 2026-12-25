//go:build !windows

package onekey

// KeepForeignCodeOut is for Windows, where programs can put their code into
// others. Elsewhere ProtectProcess stops what there is of that.
func KeepForeignCodeOut() error { return nil }
