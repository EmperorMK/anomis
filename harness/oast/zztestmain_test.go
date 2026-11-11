package oast

import (
	"os"
	"testing"

	"anomis/internal/sessiondb"
)

func TestMain(m *testing.M) {
	sessiondb.DisableDocs()
	os.Exit(m.Run())
}
