// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"testing"

	"edo.dev/ake"
)

func TestRotationInventoryStaysWithinTheManagerLimit(t *testing.T) {
	for _, test := range []struct{ available, want int }{
		{0, 1},
		{1, 1},
		{ake.MaxOneTimePreKeys, ake.MaxOneTimePreKeys},
		{ake.MaxOneTimePreKeys + 1, ake.MaxOneTimePreKeys},
	} {
		if got := rotationInventory(test.available); got != test.want {
			t.Errorf("rotationInventory(%d) = %d, want %d", test.available, got, test.want)
		}
	}
}
