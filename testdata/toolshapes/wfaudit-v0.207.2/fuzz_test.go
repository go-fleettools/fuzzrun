package golden

import "testing"

func FuzzOne(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) {}) }
