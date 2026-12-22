# How the code was reviewed

Done on 2026-12-22 and 23 on the 1Key work tree as it was on disk, including changes
that were not committed. The original was only read.

## What was read

All 479 files were listed and sorted into: used by 1Key, used only by tests, belonging
to the older product, or notes. All program code that 1Key uses was read line by line,
together with the page, the styles and the scripts. Tests were read where they touch a
change. Fonts, pictures and videos were only listed.

## What was looked for

| Question | Result |
|---|---|
| Can a saved secret reach an agent, a log, a file or another host? | No new way found. Known limits: SECURITY.md |
| Are errors swallowed? | Repairs 2, 6 and 10. What is still ignored on purpose (`_ =`): deleting temporary files that are tried again later, and closing after an error that is reported |
| Races and time | Repairs 3, 4, 5 |
| Checks that exist in one path but not in its sibling | Repair 1 |
| Signals and ends of input | Repair 8 |
| Unused code | `deadcode`, then by hand: about 12,600 lines |
| Outside connections | Only the two known files |
| Libraries | Three, all used; no known vulnerability on 2026-12-23 (`govulncheck`) |
| Private data in the files | None except the contact address the owner publishes |
| Fixed waits in the program | Only with a limit and a condition; none that just hopes |

## The state before

All tests of the original passed, apart from one failure of the browser protection
under load, which led to repair 3.

## Not done

* No attack by a person who earns a living with it.
* The tests' own code was not rewritten; some of its comments still use old numbers.
* One place where a program is started with a context that it ignores (`1key wrap`,
  which only prints text) was left as it is.
