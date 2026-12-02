package revocation

// Signatures only: the target names of go-authn/revocation at PR #39, so the
// audit has the real fuzz.yml's eight targets to cover.

import "testing"

func FuzzVerifyCRL(f *testing.F)         {}
func FuzzVerifyCRLSigned(f *testing.F)   {}
func FuzzVerifyKRL(f *testing.F)         {}
func FuzzVerifyKRLSigned(f *testing.F)   {}
func FuzzCheckCRLSignature(f *testing.F) {}
func FuzzFilePathAndRedact(f *testing.F) {}
