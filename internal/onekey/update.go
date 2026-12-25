package onekey

// Updating 1Key from its own window.
//
// For each system the website offers a note such as
// downloads/update-windows-amd64.json: what the newest version is, and the size
// and SHA-256 of its file, signed by the maker. A new program is installed
// only if that signature is right, the version is newer than this one, and the
// file is exactly the signed one. So neither the website nor anyone between it
// and this computer can make 1Key run something else, or go back to an old
// version. They can keep an update from the user; 1Key cannot notice that.
//
// The new program takes the place of the copy 1Key keeps (keepcopy.go), and the
// signed note is kept beside it. Starting an older downloaded file afterwards
// opens the newer copy (NewerCopy) instead of putting the old one back.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const (
	updateLabel = "1key-update-v1\n" // so that this key's signature means nothing elsewhere
	maxUpdate   = 100 << 20
	maxNotes    = 12
)

var (
	errUpdateBad  = errors.New("the update is not signed by 1Key's maker, or was changed on its way. Nothing was installed")
	errUpdateNone = errors.New("there is no newer version")
	errUpdateBusy = errors.New("1Key is already updating")
	errUpdateRun  = errors.New("the new version could not be started on this computer, so nothing was changed. A security program may have stopped it")
)

// Update is a newer version, as its maker describes it.
type Update struct {
	Version string   `json:"version"`
	File    string   `json:"file"`
	Size    int64    `json:"size"`
	SHA256  string   `json:"sha256"`
	Notes   []string `json:"notes"`
}

type signedUpdate struct {
	Update    []byte `json:"update"` // the exact bytes that are signed
	Signature []byte `json:"signature"`
}

// Every system has a program and a signed note of its own.
const (
	updateFor  = runtime.GOOS + "-" + runtime.GOARCH
	updateFile = "update-" + updateFor + ".json"
)

// updateName is the file of a version for this system. A signed note that names
// another one is refused: it was made for another computer.
func updateName(version string) string {
	return "1key-v" + version + "-" + updateFor + exeEnding
}

var versionRE = regexp.MustCompile(`^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$`)

// NewerVersion reports whether a is a later version than b.
func NewerVersion(a, b string) bool {
	x, y := versionRE.FindStringSubmatch(a), versionRE.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i < 4; i++ {
		n, _ := strconv.Atoi(x[i])
		m, _ := strconv.Atoi(y[i])
		if n != m {
			return n > m
		}
	}
	return false
}

// readUpdate returns what is signed in b, if the maker signed it.
func readUpdate(b []byte, key string) (Update, error) {
	var s signedUpdate
	var u Update
	pub, err := hex.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize || json.Unmarshal(b, &s) != nil ||
		!ed25519.Verify(pub, append([]byte(updateLabel), s.Update...), s.Signature) || json.Unmarshal(s.Update, &u) != nil {
		return Update{}, errUpdateBad
	}
	if !versionRE.MatchString(u.Version) || u.File != updateName(u.Version) || u.Size <= 0 || u.Size > maxUpdate || len(u.SHA256) != 64 || len(u.Notes) > maxNotes {
		return Update{}, errUpdateBad
	}
	return u, nil
}

func (u Update) is(program []byte) bool {
	sum := sha256.Sum256(program)
	return int64(len(program)) == u.Size && hex.EncodeToString(sum[:]) == u.SHA256
}

// Updater finds and installs newer versions.
type Updater struct {
	Dir  string // where the program to replace is: on Windows, the copy for agents
	Name string // of that program
	Key  string // see UpdateKey
	// Run runs a program and returns nil if it ended well.
	Run func(ctx context.Context, exe string, args ...string) error
	// For tests: other certificates, and another address for the website.
	Roots *x509.CertPool
	Dial  func(addr string) string

	mu     sync.Mutex
	found  *Update
	signed []byte
	busy   bool
	failed string    // why the last Install did not work
	next   time.Time // when the daily check is due
}

// NewUpdater returns nil where 1Key cannot update itself.
func NewUpdater(dir, name, key string, run func(context.Context, string, ...string) error) *Updater {
	switch updateFor {
	case "windows-amd64", "linux-amd64", "linux-arm64":
	default:
		return nil
	}
	if key == "" || dir == "" || name == "" {
		return nil
	}
	return &Updater{Dir: dir, Name: name, Key: key, Run: run}
}

// UpdateState is what the window shows: the newer version the last check found,
// whether it is being installed, and why that did not work.
type UpdateState struct {
	*Update
	Busy   bool   `json:"busy"`
	Failed string `json:"failed,omitempty"`
}

// State returns nil if there is no newer version.
func (p *Updater) State() *UpdateState {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.found == nil {
		return nil
	}
	return &UpdateState{p.found, p.busy, p.failed}
}

// due reports whether a day has passed since the last check, or an hour since
// one that failed: there may have been no internet.
func (p *Updater) due() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !time.Now().Before(p.next)
}

// Check asks the website for the newest version.
func (p *Updater) Check(ctx context.Context) (*Update, error) {
	p.mu.Lock()
	p.next = time.Now().Add(time.Hour)
	p.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	b, err := fetchUpdate(ctx, updateFile, 64<<10, p.Roots, p.Dial)
	if err != nil {
		return nil, err
	}
	u, err := readUpdate(b, p.Key)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = time.Now().Add(24 * time.Hour)
	if p.busy {
		return p.found, nil
	}
	if p.found, p.signed, p.failed = nil, nil, ""; NewerVersion(u.Version, Version) {
		p.found, p.signed = &u, b
	}
	return p.found, nil
}

// Install downloads the version that Check found and puts it in the place of the
// copy. That can take minutes: it returns at once, and then runs done with the
// path of the new program, or with none if it did not work (see State).
func (p *Updater) Install(ctx context.Context, done func(exe string, u Update)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy {
		return errUpdateBusy
	}
	if p.found == nil {
		return errUpdateNone
	}
	u, signed := *p.found, p.signed
	p.busy, p.failed = true, ""
	go func() {
		exe, u, err := p.install(ctx, u, signed)
		if err != nil {
			p.mu.Lock()
			p.busy, p.failed = false, err.Error()
			p.mu.Unlock()
		}
		done(exe, u) // stays busy if it worked: 1Key ends now
	}()
	return nil
}

func (p *Updater) install(ctx context.Context, u Update, signed []byte) (string, Update, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	// Asked again: since the check, an even newer one may have taken its place.
	b, err := fetchUpdate(ctx, updateFile, 64<<10, p.Roots, p.Dial)
	if err != nil {
		return "", u, err
	}
	if n, err := readUpdate(b, p.Key); err != nil {
		return "", u, err
	} else if NewerVersion(n.Version, u.Version) {
		u, signed = n, b
		p.mu.Lock()
		p.found, p.signed = &n, b
		p.mu.Unlock()
	}
	program, err := fetchUpdate(ctx, u.File, u.Size, p.Roots, p.Dial)
	if err != nil {
		return "", u, err
	}
	if !u.is(program) {
		return "", u, errUpdateBad
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return "", u, errors.New("could not create " + p.Dir)
	}
	// Tried first: a program that Windows or a virus scanner refuses must not
	// take the place of one that works. KeepCopy clears away files of this name.
	try := filepath.Join(p.Dir, copyOld+RandomToken()[:12]+exeEnding)
	defer os.Remove(try)
	if err := writeFileAtomic(try, program, 0o700); err != nil {
		return "", u, err
	}
	if p.Run(ctx, try, "version", u.Version) != nil { // ends well only if it is that version
		return "", u, errUpdateRun
	}
	to := filepath.Join(p.Dir, p.Name)
	if err := replaceProgram(to, program); err != nil {
		return "", u, err
	}
	if runtime.GOOS != "windows" { // NewerCopy is for Windows; elsewhere this is a folder of programs
		return to, u, nil
	}
	if err := writeFileAtomic(filepath.Join(p.Dir, copyNote), signed, 0o600); err != nil {
		return "", u, err
	}
	return to, u, nil
}

// NewerCopy returns the copy in dir if it is a signed later version than this
// program. A copy that was changed since is not.
func NewerCopy(dir, key string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(dir, copyNote))
	if err != nil {
		return "", false
	}
	u, err := readUpdate(b, key)
	if err != nil || !NewerVersion(u.Version, Version) {
		return "", false
	}
	exe := filepath.Join(dir, "1key.exe")
	program, err := os.ReadFile(exe)
	if err != nil || !u.is(program) {
		return "", false
	}
	return exe, true
}
