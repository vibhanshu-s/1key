# Errors found and repaired

Found by reading all of the code before the clean-up. "Fails before" means that the
new test was also run on a copy of the old code and failed there.

| # | Error | Weight |
|---|---|---|
| 1 | Replacing a key accepted a 1Key placeholder | Medium |
| 2 | A provider's broken-off answer was passed on as complete | High |
| 3 | "Could not protect the browser window" without a reason | High |
| 4 | Browser folders left behind | Medium |
| 5 | Crash when 1Key was locked or replaced during a call | High |
| 6 | Failed undo of an import or project was not reported | Medium |
| 7 | Title bar in the colours of an earlier design | Low |
| 8 | `1key mcp` did not end when told to stop | Medium |
| 9 | `"json": null` was sent as the text `null` | Low |
| 10 | The private browser started even if password saving could not be turned off | Medium |
| 11 | A connected agent could no longer start 1Key after its file was moved or replaced | Medium |
| 12 | 1Key did not open if its port was taken, or while an earlier 1Key was closing | High |

## 1. Replacing a key accepted a placeholder

**What happened.** `1key rotate`, or *Change* in the window, saved a pasted `1k_...`
as the real key. Every later call failed at the provider.
**Cause.** Only `AddKey` had the check. `RotateKey` did not, nor did either look
behind the `:` of `username:key`.
**Repair.** Both use `ErrIsPlaceholder` and `hidesPlaceholder` (`internal/onekey/service.go`).
**Test.** `TestRotateRefusesPlaceholder`. Fails before.

## 2. A broken-off answer looked complete

**What happened.** If the connection to a provider broke in the middle of an answer,
the caller got half of it with a normal ending; the log said `ok`.
**Cause.** `copyFlush` swallowed the read error, so the proxy finished the answer in
the normal way.
**Repair.** The error is returned. Programs get a broken connection, agents get
`truncated: true`, and the log says `answer_broke_off` (`internal/gateway/proxy.go`,
`internal/onekey/app_api.go`).
**Test.** `TestHalfAnAnswerIsNotPassedOnAsWhole`, `TestHalfAnAnswerIsMarkedForAgents`.
Fails before.

## 3. False "could not protect the browser window"

**What happened.** A sign-in stopped with this message now and then, mostly on a busy
computer.
**Cause.** Two sweeps closing the browser's processes could run at the same time. One
saw the half-finished work of the other as a failure. Also, the list of processes in
the job is for a moment incomplete while one starts.
**Repair.** One sweep at a time (`shieldMu`), and an incomplete list is read again for
up to one second. What counts as protected is unchanged: if a process really cannot
be closed, nothing is filled in (`internal/browser/shield_windows.go`).
**Test.** `TestSweepsAtTheSameTime`. Fails before.

## 4. Browser folders left behind

**What happened.** `TestAppWithAgent` failed once with "window folders left behind"
while the computer was very busy. For a user: folders under `cache\1key` that stayed
until the next start. They hold the private browser's profile.
**Cause.** After its processes end, Windows needs a moment to let go of the files.
1Key tried for too short a time, ignored the result, and did not wait for browsers
that had ended by themselves.
**Repair.** It waits up to 5 seconds for the end and 5 for the deletion, reports
whether the folder is gone, and logs it if not. The window and the pages are closed
side by side, so quitting is not slower (`internal/browser/browser.go`,
`cmd/1key/app.go`).
**Test.** `TestCloseWaitsForTheFolder` holds a file open for 3 seconds (deleted) and
for 9 (reported). Fails before.

## 5. Crash when 1Key was locked during a call

**What happened.** A lock, restore or quit at the same moment as a call could end 1Key
with a nil-pointer error.
**Cause.** Handlers fetched the open service several times during one call. In between
it could become nil.
**Repair.** It is fetched once per call and passed on (`app_api.go`, `control.go`).
**Test.** `TestServiceTakenAwayDuringCalls`. Fails before. Also run with the race
detector.

## 6. Failed undo was not reported

**What happened.** If `1key doctor --fix` or `1key use` failed halfway and undoing it
failed as well, only the first error was shown. The user did not learn that a file or
key was left in between.
**Cause.** Ignored errors in the undo steps (`internal/onekey/project.go`).
**Repair.** The message says that the undo is incomplete and what to do. `use` tries to
switch off all old placeholders even if one fails.
**Test.** The existing tests of import and use pass. **There is no new test for a second
failure during the undo itself.**

## 7. Title bar in the old colours

**What happened.** The window's frame was navy; the finished design is warm gray.
**Cause.** The colours are in Go code (`internal/frame/draw.go`), apart from the page's
styles, and were missed when the look changed.
**Repair.** The colours of DESIGN.md. **This is the one visible change in the app.**
**Test.** `internal/frame/draw_test.go`.

## 8. `1key mcp` did not end when told to stop

**Cause.** It waited in a read of its input and looked at the signal only afterwards.
**Repair.** Reading is done beside the wait for the signal (`cmd/1key/mcp.go`).
**Test.** `TestMCPEndsOnSignal`, `TestMCPAnswersUntilInputEnds`.

## 9. `"json": null`

**Cause.** `null` was not told apart from a value.
**Repair.** It counts as "no JSON", like leaving it out. **Test.** `TestNullJSONIsNoBody`.

## 10. Browser without its settings

**Cause.** `hardenProfile` ignored errors when it wrote the settings that turn off the
browser's own password manager.
**Repair.** The browser is not started then. **Test.** `TestLaunchFailsWithoutItsSettings`.

## 11. Agents asked to reconnect in every session

**Seen by the owner** in Claude Code after v0.1.0: "A connector needs to reconnect".
**Cause.** An agent's settings hold the full path of the 1Key file. That file was gone
(a clean-up of the project folder had deleted it), so the agent had nothing to start.
Moving 1Key or replacing it by a newer version does the same to every user. The Agents
page showed "Set up for a 1Key at another place", but only to someone who looked.
**Repair.** When the app starts, it changes the path in its own entry if the file there
is gone (`RepairAgents` in `internal/onekey/connect.go`). Entries that work, are turned
off, or are unclear stay as they are. That still needed 1Key to be opened after each
move, so since 0.1.3 agents start a copy in a folder of its own (`KeepCopy` in
`internal/onekey/keepcopy.go`), and the downloaded file may go anywhere.
**Test.** `TestRepairAgentsWhoseFileIsGone`, `TestKeepCopy`, `TestAppEveryday` (the real
program).

## 12. "The port is taken", "data is in use"

**Seen by the owner** at the start of 1Key: a warning box with a command to type.
**Cause.** 1Key insisted on port 4777, although another program, or Windows itself, can
have it. In the same way it gave up at once if an earlier 1Key was still closing. And it
deleted `run.json` of a running 1Key that was too busy to answer within two seconds.
**Repair.** The next free port is used while the own one is taken (`ListenNear` in
`internal/onekey/localnet.go`); the setting does not change. A start waits up to
30 seconds for an earlier 1Key and shows its window if it answers (`openOrShow` in
`cmd/1key/app.go`). `run.json` is left alone. Before the setup, where the taken port had
also kept 1Key from opening twice, a note in the cache folder does that now.
**Left.** A project connected with `1key use` has the port in its `.env` file. If that
port changes, `1key use .` is needed again (README).
**Test.** `TestTakenPortIsNoProblem`, `TestStartWaitsForTheOldOneToEnd`,
`TestAppEveryday` (its port is taken from start to end, and it is started twice).

## Looked at and not an error

* **Power cut.** The check file of the datastore could seem able to lock the user out
  after a crash. It is used up at each opening, so none is left then
  (`TestRecoverCrash...`, `TestKilledProgramKeepsData`).
* **Findings A1 to A4** of the earlier list (length of usernames, 2FA codes on the
  page, 2FA recognition, forced browser policy) were already repaired; their tests are
  still here and pass.
