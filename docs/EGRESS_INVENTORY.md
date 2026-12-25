# Every connection 1Key makes

There is no telemetry, crash report, account or licence call, and no setting that
turns one on. 1Key looks for updates only if you ask it to. A connection that is
not on this page does not belong in the program.

## What 1Key connects to

| Where | When | What is sent | Default | Code |
|---|---|---|---|---|
| The allow-listed provider host of one key (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `openrouter.ai`, or the host you saved), HTTPS port 443 only | An agent or program you allowed makes a request, while 1Key is unlocked | That request, and that key in one place, over TLS with the certificate checked. Never any other key, the activity log, placeholders or telemetry | **Off** until you save a key and allow its use. Proxy settings of the system are ignored; redirects are never followed | `internal/gateway/upstream.go`, which refuses every address except the key's own host on port 443 |
| 1Key's own website, `1key-app.vercel.app`, HTTPS port 443 only | You press "Check now" or "Update". Once a day while 1Key is unlocked, if you turned that on | A plain request for one file (`downloads/update-<system>.json`, or the new program), over TLS with the certificate checked. Nothing you saved, no number that stands for you, not its version. Like any website, it sees your internet address. What it answers counts only with the maker's signature | **Off** until you ask. 1Key asks once whether it may look daily. Proxy settings of the system are ignored; redirects are never followed | `internal/onekey/updatenet.go`, which refuses every other address |

## Browser windows

1Key starts an installed Chrome, Edge or Brave with an empty profile of its own.

* **The 1Key window** can look up no address but 127.0.0.1. Its page is answered
  over a private pipe.
* **The sign-in window** starts only when an agent you allowed signs in. It loads
  the saved website and whatever that website loads, like any browser, and closes
  about 20 seconds after its last page. It never uses a proxy. The services with
  which Chrome, Edge and Brave call their makers are switched off or blocked;
  `TestBrowserTalksOnlyToTheWebsite` checks this with every installed browser. A
  new browser version may bring new calls.

## On this computer only

`internal/onekey/localnet.go` holds the calls that never leave the computer: the
command line talking to the running 1Key on 127.0.0.1, and `1key doctor` checking
that 1Key can **not** be reached on the computer's other addresses.

1Key listens on 127.0.0.1 only: the proxy (port 4777, can be changed) and the
control address (a random port). On Linux the command line and `1key mcp` use a
socket in a private folder instead (`internal/onekey/private_linux.go`); it is a file,
not a network address.

## How this is checked

* `TestProductionCodeHasNoOutboundNetworkPrimitives` reads all program code and
  fails if anything outside the three files above can open a connection.
* `TestOneKeyNetworkSilence_PRVR01` watches the sockets of a running 1Key.
* `TestSocketCaptureDetectsUnexpectedEgress` shows that this watching notices a
  real connection.
* `TestEgressInventoryManifest_PRVR01` checks this page.

The watching takes repeated looks at the system's socket list. A connection that
opened and closed between two looks could be missed; that is why the code is read
as well. It is not a capture of network packets, and it ran on Windows only.

To add a destination, change this page, the tests and the code together, and have
the change reviewed.
