package integration

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedFileAndTrustedExecutableDenyHardLinks(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("test must be run as root")
	}

	trusted := buildTestBinary(t)
	unregistered := buildTestBinaryAt(t)
	protectedFile := writeSecret(t, t.TempDir())
	linkDir := t.TempDir()
	protectedLinkDir := t.TempDir()
	runAgent(t, bootstrapPolicyReadAllowedAndRegisterSiblingDir(t, trusted, protectedFile, protectedLinkDir, trusted))

	assertCanRead(t, trusted, protectedFile)
	assertReadDenied(t, unregistered, protectedFile, fmt.Sprintf("unregistered %s read protected file %s", unregistered, protectedFile))

	if err := os.Link(unregistered, filepath.Join(linkDir, "control")); err != nil {
		t.Fatalf("hard link for unprotected executable failed: %v", err)
	}

	t.Run("protected file", func(t *testing.T) {
		if err := os.Link(protectedFile, filepath.Join(linkDir, "file")); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("hard link for protected file should be denied: %v", err)
		}
	})
	t.Run("trusted executable", func(t *testing.T) {
		if err := os.Link(trusted, filepath.Join(linkDir, "executable")); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("hard link for trusted executable should be denied: %v", err)
		}
	})
	t.Run("protected destination", func(t *testing.T) {
		if err := os.Link(unregistered, filepath.Join(protectedLinkDir, "link")); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("hard link into protected directory should be denied: %v", err)
		}
	})
}
