// Package egress contains only tests. They prove that 1Key connects to nothing the
// user did not ask for: a list of allowed connections (docs/EGRESS_INVENTORY.md),
// a search of the code for network calls outside the two files that may make them,
// and a look at the open connections of the running program.
package egress
