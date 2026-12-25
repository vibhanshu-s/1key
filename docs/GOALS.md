# What 1Key is for, and what proves it

Each goal has the part that does it, the tests that prove it, and what it does not
do. `TestSecurityClaimsHaveTheirTests` fails if a test named here is removed.
How the parts work together is in [ARCHITECTURE.md](ARCHITECTURE.md); every limit is
in [SECURITY.md](SECURITY.md).

| # | Goal | Done by | Proof | Not covered |
|---|---|---|---|---|
| 1 | Agents and programs use a login or key and never see it | Vault, gateway (puts the key in, takes it out of answers), browser (the page only gets a stand-in) | `TestAppWithAgent` searches everything an agent received and every file for the saved secrets; `TestPageNeverGetsThePassword`, `TestScrubEverySpelling`, `TestScrubChangedForms`, `TestCanaryNeverAtRestOrInMetadata` | A website or API that sends a secret back split up or encrypted. Malware with full control of the computer |
| 2 | Works on most websites, without rules for single sites | `internal/browser/page.js` reads the form as a person sees it | `TestSignInOnEveryKindOfPage`, `TestSignInStyles`, `TestSignInAtAnotherAddress`, `TestSignInWithEmailOrUsername`, `TestProxyOtherWaysOfSendingAKey`, `TestKnownAPIsCanBeSaved` | Sites that check for a person, send only codes, or scramble the password inside the page: 1Key says which, and the user finishes by hand |
| 3 | 2FA is done by the user only | 1Key stops, says so, and leaves its window open | `TestTwoFactorIsHandedOff` | |
| 4 | A key that comes with a username is asked for it | The Add window: a box with the website's own name for it, wherever one can be needed | `TestKeysThatComeWithAUsername`, `TestUsernameIsNeverDropped`, `TestNewKeyKeepsItsUsername`, `TestMethodCanBeChangedWithoutTheKey`, `TestSessionInTheRealWindow` | For an API 1Key does not know the box is optional: the user has to know |
| 5 | Projects use an API without holding its key | `1key exec --ask`: the program gets a stand-in and a local address | `TestAppProjects`, `TestProjectAnswerCoversNothingElse`, `TestRunKeyRealForeignProcessRefused` | A published app: it needs its own key at its host. The program must take the address from a variable |
| 6 | One answer is enough for a whole session | **Everything else saved here** in the question | `TestSessionAllowsWhatWasShown`, `TestSessionStartsProjects`, `TestSessionProjectsOnlyWithTheKeysShown`, `TestSessionEndTakesItsProjectsAlong`, `TestSessionThatEndsUnseenEndsItsProjects`, `TestSessionInTheRealWindow`, `TestAppSession` | A new address for a login is always asked: see below |
| 7 | Agents know how to use 1Key; the user learns why from the question | Instructions and tool descriptions of `1key mcp`; the agent's reason and first request in the question | `TestMCPTellsAgentsHow`, `TestReasonIsShownAndKept`, `TestRefusedKeyIsExplained` | The reason is the agent's own claim |
| 8 | Updating takes one click | 1Key's window: **Update**. It fetches the signed new version, puts it in place and opens again | `TestAppUpdatesItself`, `TestUpdateInstall`, `TestUpdateNeedsTheMakersSignature` | Versions up to 0.1.5: one last download by hand. The passphrase is needed again |
| 9 | Moving or closing 1Key does not cut agents off | Agents start a copy that stays; entries with other 1Key files are corrected; a closed 1Key is opened | `TestAppUpdatesItself`, `TestRepairAgentsOfAnotherDownload`, `TestRepairAgentsWhoseFileIsGone`, `TestKeepCopy` | An agent whose entry points to a file that is gone: it works again after 1Key was opened once. An agent that ends everything it started can take the window it opened with it |

## Permission for a session

A session is one connection of one agent: from its first call until the agent closes,
1Key locks, the user presses **Disconnect**, or 12 hours have passed. It is tied to the
process that opened it, so nothing else can use it.

The question offers, under one passphrase:

1. **This item** for the session. The default.
2. **Some more**, picked from a list.
3. **Everything else saved here**, so that the agent can work unattended.

Rules:

* What the passphrase will allow is spelled out before it is typed, and the window
  sends those names. Something saved later is not part of it. A name that is not
  saved is ignored, so it cannot become a permission later.
* With 3 the agent may also start projects with the API keys that were allowed in
  that answer. A key allowed later on its own is not among them: that question said
  nothing about projects. **Stop access** ends this until the user allows it again. It
  first tells 1Key the folder, command and keys (`project_command`). 1Key notes
  exactly that, and only `1key exec` starting exactly that gets a stand-in. Without 3
  the same call asks the user.
  Trusting "whatever the agent's process started" instead would be simpler, but
  Windows lets every program choose its parent, so any program could have claimed it.
* With nothing else saved, the box reads **Starting your projects with it too**.
* What came from a session ends with it: its notes, and the keys of projects it started.
* **Never part of it:** typing a login at an address it was not saved for. That is the
  one step where a wrong yes gives the password away for good, and a website can cause
  the question, not only the agent. It is asked once per login.

## Keys with a username

Saved as `username:key`, encrypted together, sent as HTTP Basic. The username is as
hidden as the key. `knownAPIs` in `sites.go` holds what an API calls it ("Account SID",
"Email address"). For any other API the box is optional; filling it in chooses the
method, which the user can still change. Replacing the key keeps the username.

Many websites show a key only once. So its username and the way it is sent can be
changed later without the key: under **Change**, with the passphrase if 1Key asks for
it. The address cannot be changed, because that would send the key somewhere else.
The way is sealed together with the key; both change in one step or not at all.

## Before a commit

`scripts/check.ps1` (or `check.sh`), then `go test -tags onekey_e2e ./cmd/1key`, both
without a failure ([TESTING.md](TESTING.md)). For a change to permission, secrets or
the window: the test first, seen failing.
