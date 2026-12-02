package scim

// Signatures only: the target names of go-authn/scim at PR #17.

import "testing"

func FuzzIfNoneMatch(f *testing.F)         {}
func FuzzFilter(f *testing.F)              {}
func FuzzFilterOnSelectedMap(f *testing.F) {}
func FuzzPatchPath(f *testing.F)           {}
func FuzzPatchThenDecode(f *testing.F)     {}
func FuzzFoldKey(f *testing.F)             {}
func FuzzPatch(f *testing.F)               {}
func FuzzServer(f *testing.F)              {}
