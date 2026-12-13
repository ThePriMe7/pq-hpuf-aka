set hess [expr {$::ro_kind eq "hess"}]
set n_stage [expr {$hess ? 3 : 5}]
set per [expr {$hess ? 2 : 1}]
set osc {}
if {$hess} {
    set ro_luts [get_cells -hier -filter {REF_NAME =~ LUT* && NAME =~ "*u_puf/osc*u_ro/u_*"}]
    foreach c $ro_luts {
        if {![regexp {osc\[(\d+)\]\.u_ro/u_(nand|inv1|inv2)$} $c -> g k]} { error "RO cell name not understood: $c" }
        dict set osc $g [lsearch {nand inv1 inv2} $k] $c
    }
} else {
    set ro_luts [get_cells -hier -filter {REF_NAME == LUT3 && NAME =~ "*u_puf/osc*u_ro/stage*u_toffoli"}]
    foreach c $ro_luts {
        if {![regexp {osc\[(\d+)\]\.u_ro/stage\[(\d+)\]} $c -> g s]} { error "RO cell name not understood: $c" }
        dict set osc $g $s $c
    }
}
set n_osc [dict size $osc]
if {$n_osc == 0 || $n_osc % 2 != 0} { error "RO macro: found $n_osc oscillators" }
dict for {g st} $osc {
    if {[dict size $st] != $n_stage} { error "RO macro: oscillator $g has [dict size $st] stages, expected $n_stage" }
}
set divs [dict create]
foreach c [get_cells -quiet -hier -filter {REF_NAME =~ FD* && NAME =~ "*u_puf/osc*div*_reg"}] {
    if {[regexp {osc\[(\d+)\]\.div(\d)_reg} $c -> g k]} { dict set divs $g $k $c }
}
set div_mode [expr {[dict size $divs] > 0}]
if {$div_mode && [dict size $divs] != $n_osc} { error "RO macro: found divider registers for [dict size $divs] of $n_osc oscillators" }
set extra_of [dict create]
set tiles {}
foreach t [get_tiles -filter {TYPE == CLBLL_L}] {
    set sites [lsort -dictionary [get_sites -of_objects $t]]
    if {[llength $sites] != 2} { continue }
    regexp {SLICE_X(\d+)Y(\d+)} [lindex $sites 0] -> x y
    lappend tiles [list [expr {$x * 1000 + $y}] $x $y [lindex $sites 0] [lindex $sites 1]]
}
set tiles [lmap t [lsort -integer -index 0 $tiles] {lrange $t 1 end}]
set ymax [tcl::mathfunc::max {*}[lmap t $tiles {lindex $t 1}]]
set cols [dict create]
foreach t $tiles {
    lassign $t x y s0 s1
    if {$x < $::ro_x_min || $y < 4 || $y > $ymax - 4 || ($y % 50 == 24) || ($y % 50 == 25)} { continue }
    dict lappend cols $x $t
}
set slots {}
foreach x [lsort -integer [dict keys $cols]] {
    set col [dict get $cols $x]
    set i 0
    while {$i + 1 < [llength $col]} {
        set a [lindex $col $i]
        set b [lindex $col [expr {$i + 1}]]
        if {[lindex $b 1] == [lindex $a 1] + 1} {
            lappend slots $a $b
            incr i 2
        } else {
            incr i 1
        }
    }
    if {[llength $slots] >= $n_osc * $per} { break }
}
if {[llength $slots] < $n_osc * $per} { error "RO macro: only [llength $slots] CLBLL_L slots from X$::ro_x_min for $n_osc oscillators (die rows Y0..Y$ymax)" }
set bels {A6LUT B6LUT C6LUT D6LUT}
set used_sites {}
set gate_luts {}
set gate_of [dict create]
for {set g 0} {$g < $n_osc} {incr g} {
    lassign [lindex $slots [expr {$g * $per}]] x y s0 s1
    if {$hess} {
        for {set s 0} {$s < 3} {incr s} {
            set cell [dict get $osc $g $s]
            set_property BEL [lindex $bels $s] $cell
            set_property LOC $s0 $cell
            set_property LOCK_PINS [expr {$s == 0 ? {I0:A6 I1:A1} : {I0:A6}}] $cell
        }
        set drv ""
    } else {
    for {set s 0} {$s < 5} {incr s} {
        set cell [dict get $osc $g $s]
        if {$s < 4} {
            set_property BEL [lindex $bels $s] $cell
            set_property LOC $s0 $cell
        } else {
            set_property BEL A6LUT $cell
            set_property LOC $s1 $cell
        }
        set_property LOCK_PINS {I0:A1 I1:A2 I2:A6} $cell
    }
    set first [dict get $osc $g 0]
    set drv [get_cells -of_objects [get_pins -leaf -filter {DIRECTION == OUT} -of_objects [get_nets -of_objects [get_pins $first/I2]]]]
    if {[llength $drv] != 1 || ![string match LUT* [get_property REF_NAME $drv]]} { error "RO macro: oscillator $g stage-0 input is driven by '$drv', expected one enable LUT" }
    set_property BEL B6LUT $drv
    set_property LOC $s1 $drv
    lappend gate_luts $drv
    dict set gate_of $g $drv
    }
    set s4 [dict get $osc $g [expr {$n_stage - 1}]]
    set n4 [get_nets -of_objects [get_pins $s4/O]]
    set_property DONT_TOUCH false [get_nets -segments $n4]
    set loads [get_pins -leaf -filter {DIRECTION == IN} -of_objects [get_nets -segments $n4]]
    set ext {}
    foreach pin $loads { if {[get_cells -of_objects $pin] ne $drv} { lappend ext $pin } }
    if {[llength $ext] == 0} { error "RO macro: oscillator $g has no load outside its loop" }
    set parent [get_property PARENT $s4]
    set pfx [expr {$parent eq "" ? "" : "$parent/"}]
    set buf [create_cell -reference LUT1 ${pfx}ro_obuf_$g]
    if {[llength [get_cells -quiet ${pfx}ro_obuf_$g]] != 1} { error "RO macro: could not create output buffer for oscillator $g" }
    set buf [get_cells ${pfx}ro_obuf_$g]
    set_property INIT 2'h2 $buf
    set onet [create_net ${pfx}ro_obuf_o_$g]
    if {[llength [get_nets -quiet ${pfx}ro_obuf_o_$g]] != 1} { error "RO macro: could not create output net for oscillator $g" }
    set onet [get_nets ${pfx}ro_obuf_o_$g]
    foreach pin $ext { disconnect_net -objects $pin }
    connect_net -hier -net $onet -objects [concat [get_pins $buf/O] $ext]
    connect_net -hier -net $n4 -objects [get_pins $buf/I0]
    set_property DONT_TOUCH true $buf
    set_property BEL C6LUT $buf
    set_property LOC $s1 $buf
    set_property LOCK_PINS {I0:A6} $buf
    lappend gate_luts $buf
    if {$div_mode} {
        set d0 [dict get $divs $g 0]
        set d1 [dict get $divs $g 1]
        foreach ff [list $d0 $d1] site [list $s0 $s1] bel_lut {D6LUT D5LUT} {
            set inv [get_cells -of_objects [get_pins -leaf -filter {DIRECTION == OUT} -of_objects [get_nets -of_objects [get_pins $ff/D]]]]
            if {[llength $inv] != 1 || ![string match LUT* [get_property REF_NAME $inv]]} { error "RO macro: oscillator $g divider $ff D is driven by '$inv', expected one inverter LUT" }
            set_property BEL AFF $ff
            set_property LOC $site $ff
            set_property BEL $bel_lut $inv
            set_property LOC $s1 $inv
            lappend gate_luts $ff $inv
        }
        if {$hess} {
            if {![dict exists $divs $g 2] || ![dict exists $divs $g 3]} { error "RO macro: oscillator $g lacks the second divide-by-four stage" }
            lassign [lindex $slots [expr {$g * $per + 1}]] xe ye e0 e1
            lappend used_sites $e0 $e1
            foreach ff [list [dict get $divs $g 2] [dict get $divs $g 3]] site [list $e0 $e1] bel_lut {A6LUT A6LUT} {
                set inv [get_cells -of_objects [get_pins -leaf -filter {DIRECTION == OUT} -of_objects [get_nets -of_objects [get_pins $ff/D]]]]
                if {[llength $inv] != 1 || ![string match LUT* [get_property REF_NAME $inv]]} { error "RO macro: oscillator $g divider $ff D is driven by '$inv', expected one inverter LUT" }
                set_property BEL AFF $ff
                set_property LOC $site $ff
                set_property BEL $bel_lut $inv
                set_property LOC $site $inv
                lappend gate_luts $ff $inv
            }
        }
    }
    lappend used_sites $s0 $s1
}
set pf [open $::out/ro_placement.csv w]
puts $pf "osc,pair,role,column_x,row_y,left_slice,right_slice"
for {set g 0} {$g < $n_osc} {incr g} {
    lassign [lindex $slots [expr {$g * $per}]] x y s0 s1
    puts $pf "$g,[expr {$g / 2}],[expr {$g % 2 ? "b" : "a"}],$x,$y,$s0,$s1"
}
close $pf
set xs [lsort -integer -unique [lmap t [lrange $slots 0 [expr {$n_osc * $per - 1}]] {lindex $t 0}]]
set ys [lsort -integer [lmap t [lrange $slots 0 [expr {$n_osc * $per - 1}]] {lindex $t 1}]]
create_pblock pb_ro_puf
add_cells_to_pblock pb_ro_puf [concat $ro_luts $gate_luts]
foreach x $xs {
    resize_pblock pb_ro_puf -add "SLICE_X${x}Y[lindex $ys 0]:SLICE_X[expr {$x + 1}]Y[lindex $ys end]"
}
set taken [concat $xs [lmap x $xs {expr {$x + 1}}]]
set free_cols [lsort -integer -unique [lmap s [get_sites -filter {SITE_TYPE =~ SLICE*}] {regexp {SLICE_X(\d+)Y} $s -> sx; expr {$sx % 2 == 0 && $sx ni $taken && ($sx + 1) ni $taken ? $sx : [continue]}}]]
set spare [lmap x $free_cols {expr {$x > [lindex $xs end] ? $x : [continue]}}]
if {[llength $spare] == 0} { set spare $free_cols }
if {[llength $spare] == 0} { error "RO macro: no free slice column pair for pblock headroom" }
resize_pblock pb_ro_puf -add "SLICE_X[lindex $spare 0]Y[lindex $ys 0]:SLICE_X[expr {[lindex $spare 0] + 1}]Y[lindex $ys end]"
set_property IS_SOFT FALSE [get_pblocks pb_ro_puf]
set_property EXCLUDE_PLACEMENT 1 [get_pblocks pb_ro_puf]
puts "RO macro: $n_osc oscillators in [llength $xs] CLBLL_L columns X[lindex $xs 0]..X[lindex $xs end], rows Y[lindex $ys 0]..Y[lindex $ys end]; die rows Y0..Y$ymax; edge rows Y0-3 and Y[expr {$ymax - 3}]-Y$ymax and the rows beside each HCLK row skipped (kind $::ro_kind, $n_stage stages, divider mode $div_mode); pblock headroom column X[lindex $spare 0]"
