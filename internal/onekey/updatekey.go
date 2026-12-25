package onekey

// UpdateKey is the public half (Ed25519, hex) of the key that signs updates.
// The private half never comes near this repository: docs/MAINTENANCE.md. With
// none, this 1Key cannot update itself, and scripts/build-1key-dist.sh makes
// only a trial.
const UpdateKey = "e2ae91f0d8a28175a802bcd5fe8b42967d85cf6ed13c45d79ee69cea7084b19b"
