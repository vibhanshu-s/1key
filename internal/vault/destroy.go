package vault

import (
	"context"
	"database/sql"
	"time"
)

// DestroyDeadSecretsTx overwrites the ciphertext and wrapped data key of every
// version that is no longer in use (retired or revoked) and of every version
// belonging to providerID (pass "" for none), then marks them purged. After
// commit those secrets cannot be decrypted again, whatever a later edit does
// to the status columns. A copy of the database made earlier is out of reach.
func DestroyDeadSecretsTx(ctx context.Context, tx *sql.Tx, providerID string, now time.Time) error {
	// Zero freed pages too, so old bytes do not linger in the file.
	var on int
	if err := tx.QueryRowContext(ctx, `PRAGMA secure_delete = ON`).Scan(&on); err != nil {
		return staticStoreFailure()
	}
	// Everything except live versions of other active 1Key keys. The same condition is then
	// checked again, so an overwrite that did not happen is an error.
	const dead = ` (status NOT IN ('active','pending') OR provider_id = ? OR credential_id NOT IN (SELECT credential_id FROM onekey_keys WHERE status = 'active')) AND (wrapped_dek <> zeroblob(48) OR ciphertext <> zeroblob(17))`
	if _, err := tx.ExecContext(ctx, `UPDATE vault_credential_versions SET
			secret_nonce = zeroblob(12), ciphertext = zeroblob(17), ciphertext_sha256 = zeroblob(32),
			dek_wrap_nonce = zeroblob(12), wrapped_dek = zeroblob(48), status = ?, purged_at = ?
		WHERE`+dead, VersionStatusPurged, now.UTC().Format(time.RFC3339Nano), providerID); err != nil {
		return staticStoreFailure()
	}
	var left int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_credential_versions WHERE`+dead, providerID).Scan(&left); err != nil || left != 0 {
		return staticStoreFailure()
	}
	return nil
}
