set ap_luts [get_cells -hier -filter {REF_NAME == LUT6 && NAME =~ "*spuf*u_chain/stage*"}]
set ap [dict create]
foreach c $ap_luts {
    if {![regexp {chain\[(\d+)\]\.u_chain/stage\[(\d+)\]\.u_(top|bot)} $c -> ch st side]} { error "APUF cell name not understood: $c" }
    dict set ap $ch $st $side $c
}
set n_ch [dict size $ap]
if {$n_ch == 0} { error "APUF: no chains found" }
set n_st [dict size [dict get $ap 0]]
set cols [dict create]
foreach t [get_tiles -filter {TYPE == CLEL_R}] {
    set s [get_sites -of_objects $t]
    if {[llength $s] != 1} { continue }
    regexp {SLICE_X(\d+)Y(\d+)} $s -> x y
    if {$x <= $::ap_x_min} { continue }
    dict lappend cols $x $y
}
set chosen {}
foreach x [lsort -integer [dict keys $cols]] {
    set ys [lsort -integer [dict get $cols $x]]
    foreach y0 $ys {
        set ok 1
        for {set i 0} {$i <= $n_st} {incr i} { if {[expr {$y0 + $i}] ni $ys} { set ok 0; break } }
        if {$ok} { lappend chosen [list $x $y0]; break }
    }
    if {[llength $chosen] == $n_ch} { break }
}
if {[llength $chosen] < $n_ch} { error "APUF: only [llength $chosen] CLEL_R columns with [expr {$n_st + 1}] free rows right of X$::ap_x_min" }
set pf [open $::out/apuf_placement.csv w]
puts $pf "chain,column_x,row_y0,stages"
for {set ch 0} {$ch < $n_ch} {incr ch} {
    lassign [lindex $chosen $ch] x y0
    puts $pf "$ch,$x,$y0,$n_st"
    for {set i 0} {$i < $n_st} {incr i} {
        set site SLICE_X${x}Y[expr {$y0 + $i}]
        foreach side {top bot} bel {A6LUT E6LUT} {
            set cell [dict get $ap $ch $i $side]
            set_property BEL $bel $cell
            set_property LOC $site $cell
            set_property LOCK_PINS {I0:A1 I1:A2 I2:A3 I3:A4 I4:A5 I5:A6} $cell
        }
    }
    set arb [get_cells -hier -filter "REF_NAME == FDCE && NAME =~ *spuf*chain\[$ch\].u_chain/u_arb"]
    if {[llength $arb] != 1} { error "APUF: arbiter of chain $ch not found" }
    set_property BEL AFF $arb
    set_property LOC SLICE_X${x}Y[expr {$y0 + $n_st}] $arb
}
close $pf
puts "APUF macro: $n_ch chains of $n_st stages, columns [lmap c $chosen {lindex $c 0}], placement in apuf_placement.csv"
