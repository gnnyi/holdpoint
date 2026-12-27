//go:build !unix

package audit

import (
	"errors"
	"os"
)

func lock(*os.File) error {
	return errors.New("file locking is only implemented for Unix systems")
}
