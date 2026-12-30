//go:build cgo && go1.24

package ragel

// These leaf calls keep neither Go pointers nor callbacks. Older cgo
// toolchains use the same implementations with conservative call frames.

/*
#cgo noescape ragel_form_drain
#cgo nocallback ragel_form_drain
#cgo noescape response_advance
#cgo nocallback response_advance
#cgo noescape ragel_scan_raw_fast
#cgo nocallback ragel_scan_raw_fast
#cgo noescape ragel_scan_arena4_cgo
#cgo nocallback ragel_scan_arena4_cgo
#cgo noescape ragel_scan_arena8_cgo
#cgo nocallback ragel_scan_arena8_cgo
#cgo noescape ragel_finish_one_arena_job_cgo
#cgo nocallback ragel_finish_one_arena_job_cgo
#cgo noescape ragel_scan_arena16_cgo
#cgo nocallback ragel_scan_arena16_cgo
#cgo noescape ragel_scan_arena64_cgo
#cgo nocallback ragel_scan_arena64_cgo
#cgo noescape ragel_sd_step_one_and_sketch
#cgo nocallback ragel_sd_step_one_and_sketch
#cgo noescape ragel_sd_finish
#cgo nocallback ragel_sd_finish
#cgo noescape ragel_raw_prefix
#cgo nocallback ragel_raw_prefix
#cgo noescape ragel_ensure_morpheme_fast
#cgo nocallback ragel_ensure_morpheme_fast
#cgo noescape ragel_wide_delayed_run
#cgo nocallback ragel_wide_delayed_run
#cgo noescape ragel_lang_view_run
#cgo nocallback ragel_lang_view_run
#cgo noescape ragel_surface_only_run
#cgo nocallback ragel_surface_only_run
*/
import "C"
