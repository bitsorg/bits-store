// SPDX-License-Identifier: Apache-2.0

package server

import (
	"os"
	"testing"
)

// Tests see -data's file system with room, whatever the host's; a test may say otherwise.
func TestMain(m *testing.M) {
	diskSpace = func(string) (int64, int64, error) { return 100 << 30, 50 << 30, nil }
	os.Exit(m.Run())
}
