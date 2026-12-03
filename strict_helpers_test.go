package main

// toleranceFindings is the strict gate with the go.mod question answered "fine":
// the older tests are about the shape of the command, the workflow and the
// shell; the go.mod judgement has its own tests (strict_round5_test.go), and the
// production callers use toleranceFindingsIn or scanFindings.
func toleranceFindings(src []byte) ([]finding, error) {
	return toleranceFindingsIn(src, func(dir, name string) string { return "" })
}
