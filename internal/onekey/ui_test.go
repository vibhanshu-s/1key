package onekey

import (
	"regexp"
	"strings"
	"testing"
)

func readUIFile(t *testing.T, name string) string {
	t.Helper()
	b, err := uiFS.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// UX-04 / HIGH finding: browser-native prompt()/confirm() must never return to
// the dashboard UI files (they show secrets in clear text and look foreign).
func TestUINoBrowserPromptOrConfirm(t *testing.T) {
	re := regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_$])(window\.)?(prompt|confirm|alert)\s*\(`)
	for _, name := range []string{"ui/index.html", "ui/app.js", "ui/app.css"} {
		src := readUIFile(t, name)
		for i, line := range strings.Split(src, "\n") {
			if m := re.FindString(line); m != "" {
				t.Errorf("%s:%d uses browser-native dialog call %q: %s", name, i+1, strings.TrimSpace(m), strings.TrimSpace(line))
			}
		}
	}
}

// Every secret field is masked, never prefilled, and emptied when it was sent
// or its dialog closes; every dialog can be cancelled and shows its errors.
func TestUISecretsAndDialogs(t *testing.T) {
	html, js := readUIFile(t, "ui/index.html"), readUIFile(t, "ui/app.js")
	for _, in := range regexp.MustCompile(`<input[^>]*>`).FindAllString(html, -1) {
		if regexp.MustCompile(`name="(passphrase|again|password|secret)"`).MatchString(in) {
			if !strings.Contains(in, `type="password"`) || !strings.Contains(in, `autocomplete="`) || strings.Contains(in, "value=") {
				t.Errorf("secret field not masked or prefilled: %s", in)
			}
		}
	}
	for _, id := range []string{"dlg-add", "dlg-edit", "dlg-sure", "dlg-ask"} {
		i := strings.Index(html, `<dialog id="`+id+`"`)
		if i < 0 {
			t.Fatalf("missing dialog %s", id)
		}
		b := html[i : i+strings.Index(html[i:], "</dialog>")]
		if !strings.Contains(b, "aria-labelledby=") || !strings.Contains(b, `class="form-error" role="alert"`) {
			t.Errorf("%s: no title or error line", id)
		}
		if !strings.Contains(b, "data-cancel") && !strings.Contains(b, `id="ask-deny"`) {
			t.Errorf("%s cannot be cancelled", id)
		}
	}
	for _, want := range []string{
		`try { await act(v, form); clearSecrets(form); }`,
		`for (const i of $$("[name=passphrase],[name=again]", form)) i.value = ""`,
		`d.addEventListener("close", () => { clearSecrets(d);`,
		`$("#ask-title").focus()`,                             // stray keys do nothing
		`Date.now() < armedAt`,                                // nor do stray clicks
		`$("#ask-more").open ? $$("#ask-also input:checked")`, // hidden ticks do not count
		`$("#ask-also").addEventListener("change", drawPicked);`,
		`if (Date.now() - lastKey < ($("dialog[open]") ? 5000 : 1500)) return;`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lost %q", want)
		}
	}
	for _, bad := range []string{"localStorage", "sessionStorage", "indexedDB", "document.cookie", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "console."} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js uses %q", bad)
		}
	}
}

func TestUINarrowAndThemes(t *testing.T) {
	html, css := readUIFile(t, "ui/index.html"), readUIFile(t, "ui/app.css")
	if !strings.Contains(html, `<meta name="viewport" content="width=device-width, initial-scale=1">`) {
		t.Error("missing viewport meta")
	}
	for _, want := range []string{"@media (max-width: 700px)", "color-scheme: dark;", "overflow-wrap: anywhere", ":focus-visible"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %q", want)
		}
	}
	// The app is dark blue whatever theme Windows uses: no second theme to fall out of step.
	if strings.Contains(css, "prefers-color-scheme") {
		t.Error("app.css has a second colour theme")
	}
}
