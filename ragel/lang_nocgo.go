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
