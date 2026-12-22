// Package export atomically exposes the selected agy OAuth token file.
package export

import (
	"os"

	"agyquota/internal/atomicfile"
	"agyquota/internal/domain"
)

// Token validates tokenJSON and atomically replaces path with mode 0600.
func Token(path string, tokenJSON []byte) error {
	if err := domain.ValidateToken(tokenJSON); err != nil {
		return err
	}
	return atomicfile.WriteFile(path, tokenJSON, 0o600)
}

// Read returns the raw contents of the exported token file at path.
func Read(path string) ([]byte, error) {
	return os.ReadFile(path)
}
