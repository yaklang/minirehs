//go:build !cgo

package ragel

type langPlanNative struct{}
type langNativeState struct{}

func buildLangPlanNative(p *LanguagePlan) *langPlanNative {
	return nil
}

func (r *languageCursor) runViewNative(viewIdx int, src []byte) int {
	return 0
}

func (r *languageCursor) runPrefixRecordsNative(src []byte) int {
	return 0
}

func (n *langPlanNative) canPassiveRoot() bool {
	return false
}

func (r *languageCursor) runPassiveRootNative(src []byte, shared, forks uint16, earliest int) int {
	return 0
}
