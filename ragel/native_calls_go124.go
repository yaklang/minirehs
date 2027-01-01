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
#cgo noescape ragel_lang_passive_root
#cgo nocallback ragel_lang_passive_root
#cgo noescape ragel_surface_only_run
#cgo nocallback ragel_surface_only_run
#cgo noescape ragel_pk_lookup_edge
#cgo nocallback ragel_pk_lookup_edge
#cgo noescape ragel_pk_run_packet
#cgo nocallback ragel_pk_run_packet
#cgo noescape ragel_pk_run_packet_ex
#cgo nocallback ragel_pk_run_packet_ex
#cgo noescape ragel_pk_exec_actions
#cgo nocallback ragel_pk_exec_actions
#cgo noescape ragel_pk_fill_surface
#cgo nocallback ragel_pk_fill_surface
#cgo noescape ragel_pk_sample_windows
#cgo nocallback ragel_pk_sample_windows
#cgo noescape ragel_part_advance_closed
#cgo nocallback ragel_part_advance_closed
#cgo noescape ragel_sketch_packed_bins
#cgo nocallback ragel_sketch_packed_bins
#cgo noescape ragel_sketch_bytes_bins
#cgo nocallback ragel_sketch_bytes_bins
*/
import "C"
