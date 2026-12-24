# Final review, v0.1.0 for Windows (2026-12-23)

**Verdict: can be released as an early release. It is not a finished, proven product.**

This review was made by the AI that did the clean-up and the repairs. It is not
independent. The last independent strict rating was 66 of 100, before these repairs;
that scale asks for 85. The reviewer's own estimate now is **81: below that bar.** The
owner decided to release it as an early release, knowing this.

Versions 0.1.2 and 0.1.3 repair two errors that the owner met on the first day
(BUG_REPORT 11 and 12). All tests were run again on it. Version 0.1.4
refuses passphrases that are guessed first and removes more forms of a key from API
answers; all tests were run again. Version 0.1.5 repairs saving and using logins
(CHANGELOG.md) and adds projects; all tests were run again. The rest of the table is from 0.1.0.

## Checked

| Check | Result |
|---|---|
| All tests on the released code | None failed. The four large packages ran 296 tests: 289 passed, 7 were skipped here (docs/TESTING.md says why). All other packages pass |
| Race detector: gateway, vault, logs, redaction, connections; in `onekey` the tests of locking, agents and permission | No race |
| 11 fuzz tests, 8 seconds each | No failure |
| Known vulnerabilities in the libraries (`govulncheck`) | None |
| Release build, made twice | Identical |
| The release file by hand: opens its window, which is left out of screenshots; answers over MCP | Works |
| Builds and `go vet` for Linux and macOS | Pass; nothing was run there |
| Original files | Unchanged |

**35 faults were planted** in copies of the code, one at a time, in the proxy,
permission, cleaning, password, log and encryption parts. Tests noticed 31. One was
harmless, because the same check follows again. Three were not noticed: an unusual
redirect, too cheap passphrase settings, and a log joined from two real ones. The code
was right in all three; tests were added and they notice the fault now
(`TestEveryRedirectIsRefused`, `TestArgon2SettingsHaveLimits`,
`TestVerifyDetectsJoinedLogs`).

## Not proven

* One real website login has been used with it, by the owner on 2026-12-23. No real API key has.
* No outside security expert has looked at it.
* No real power cut, no long run, no slow computer was tried.
* The program is not code-signed: Windows shows "unknown publisher".
* On 2026-12-24 Windows Defender removed one *test* build of 0.1.5 as
  `Trojan:Win32/Bearfoos.A!ml`. The ending `!ml` means a guess by a learned model, not
  a known virus. Release builds of 0.1.4 and 0.1.5 were scanned the same day and
  nothing was found, and later test builds were not removed. It can happen to a user,
  though. What helps is a code-signing certificate, and reporting the file to Microsoft
  as a mistake; not telling people to switch Defender off.

## Known weaknesses and open points

* Everything under "Known weaknesses" in [SECURITY.md](SECURITY.md). The most important:
  an allowed agent acts as you; an administrator-level program or keylogger is not
  stopped; the sign-in window is the weakest part.
* Repair 6 (a failed undo is reported) has no test of its own.
* If an API breaks off its answer in the middle of printing your key, the part already
  sent cannot be recognised as the key (SECURITY.md, weakness 3: "shortened").

Start with a login and a key that you can replace.
