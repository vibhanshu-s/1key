# Every connection 1Key makes

There is no telemetry, update check, crash report, account or licence call, and
no setting that turns one on. A connection that is not on this page does not
belong in the program.

## What 1Key connects to

| Where | When | What is sent | Default | Code |
|---|---|---|---|---|
| The allow-listed provider host of one key (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `openrouter.ai`, or the host you saved), HTTPS port 443 only | An agent or program you allowed makes a request, while 1Key is unlocked | That request, and that key in one place, over TLS with the certificate checked. Never any other key, the activity log, placeholders or telemetry | **Off** until you save a key and allow its use. Proxy settings of the system are ignored; redirects are never followed | `internal/gateway/upstream.go`, which refuses every address except the key's own host on port 443 |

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
control address (a random port).

## How this is checked

* `TestProductionCodeHasNoOutboundNetworkPrimitives` reads all program code and
  fails if anything outside the two files above can open a connection.
* `TestOneKeyNetworkSilence_PRVR01` watches the sockets of a running 1Key.
* `TestSocketCaptureDetectsUnexpectedEgress` shows that this watching notices a
  real connection.
* `TestEgressInventoryManifest_PRVR01` checks this page.

The watching takes repeated looks at the system's socket list. A connection that
opened and closed between two looks could be missed; that is why the code is read
as well. It is not a capture of network packets, and it ran on Windows only.

To add a destination, change this page, the tests and the code together, and have
the change reviewed.
