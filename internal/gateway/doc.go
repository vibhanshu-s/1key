// Package gateway is the local proxy. A program sends its request with a stand-in
// key; the proxy looks the stand-in up, puts the real key in its place, sends the
// request to the one host the key belongs to, and removes the key from the answer
// should it appear there in any form.
//
// The package never sees the vault or the database: it is given a Grant whose
// secret can only be used inside a callback. internal/archtest checks that no
// import leads there, not even through another package.
package gateway
