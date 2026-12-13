set ro_luts [get_cells -hier -filter {REF_NAME == LUT3 && NAME =~ "*u_puf/osc*u_ro/stage*u_toffoli"}]
set osc {}
foreach c $ro_luts {
    if {![regexp {osc\[(\d+)\]\.u_ro/stage\[(\d+)\]} $c -> g s]} { error "RO cell name not understood: $c" }
    dict set osc $g $s $c
}
set n_osc [dict size $osc]
if {$n_osc == 0 || $n_osc % 2 != 0} { error "RO macro: found $n_osc oscillators" }
dict for {g st} $osc {
    if {[dict size $st] != 5} { error "RO macro: oscillator $g has [dict size $st] stages, expected 5" }
}
set divs [dict create]
foreach c [get_cells -quiet -hier -filter {REF_NAME =~ FD* && NAME =~ "*u_puf/osc*div*_reg"}] {
    if {[regexp {osc\[(\d+)\]\.div(\d)_reg} $c -> g k]} { dict set divs $g $k $c }
}
if {[dict size $divs] != $n_osc} { error "RO macro: found divider registers for [dict size $divs] of $n_osc oscillators" }
set extra_of [dict create]
set tiles {}
foreach t [get_tiles -filter {TYPE == CLEL_R}] {
    set sites [get_sites -of_objects $t]
    if {[llength $sites] != 1} { continue }
    regexp {SLICE_X(\d+)Y(\d+)} [lindex $sites 0] -> x y
    lappend tiles [list [expr {$x * 1000 + $y}] $x $y [lindex $sites 0]]
}
set tiles [lmap t [lsort -integer -index 0 $tiles] {lrange $t 1 end}]
set ymax [tcl::mathfunc::max {*}[lmap t $tiles {lindex $t 1}]]
set cols [dict create]
foreach t $tiles {
    lassign $t x y s
    set r [expr {$y % 60}]
    if {$x < $::ro_x_min || $x in $::ro_x_skip || $y < 4 || $y > $ymax - 4 || $r == 0 || $r == 59 || $r == 29 || $r == 30} { continue }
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
            lappend slots [list $x [lindex $a 1] [lindex $a 2] [lindex $b 2]]
            incr i 2
        } else {
            incr i 1
        }
    }
    if {[llength $slots] >= $n_osc} { break }
}
if {[llength $slots] < $n_osc} { error "RO macro: only [llength $slots] CLEL_R slot pairs from X$::ro_x_min for $n_osc oscillators (die rows Y0..Y$ymax)" }
set stage_bels {A6LUT B6LUT C6LUT D6LUT E6LUT}
set gate_luts {}
set gate_of [dict create]
for {set g 0} {$g < $n_osc} {incr g} {
    lassign [lindex $slots $g] x y s0 s1
    for {set s 0} {$s < 5} {incr s} {
        set cell [dict get $osc $g $s]
        set_property BEL [lindex $stage_bels $s] $cell
        set_property LOC $s0 $cell
        set_property LOCK_PINS {I0:A1 I1:A2 I2:A6} $cell
    }
    set first [dict get $osc $g 0]
    set drv [get_cells -of_objects [get_pins -leaf -filter {DIRECTION == OUT} -of_objects [get_nets -of_objects [get_pins $first/I2]]]]
    if {[llength $drv] != 1 || ![string match LUT* [get_property REF_NAME $drv]]} { error "RO macro: oscillator $g stage-0 input is driven by '$drv', expected one enable LUT" }
    set_property BEL F6LUT $drv
    set_property LOC $s0 $drv
    set n4_drv [get_nets -of_objects [get_pins [dict get $osc $g 4]/O]]
    set gate_lock {}
    foreach ip [get_pins -filter {DIRECTION == IN} -of_objects $drv] {
        set pn [get_property REF_PIN_NAME $ip]
        lappend gate_lock "$pn:[expr {[get_nets -of_objects $ip] eq $n4_drv ? "A6" : "A1"}]"
    }
    if {[llength $gate_lock] != 2} { error "RO macro: oscillator $g enable gate has [llength $gate_lock] inputs, expected 2" }
    set_property LOCK_PINS $gate_lock $drv
    lappend gate_luts $drv
    dict set gate_of $g $drv
    set s4 [dict get $osc $g 4]
    set n4 [get_nets -of_objects [get_pins $s4/O]]
    set_property DONT_TOUCH false [get_nets -segments $n4]
    set loads [get_pins -leaf -filter {DIRECTION == IN} -of_objects [get_nets -segments $n4]]
    set ext {}
    foreach pin $loads { if {[get_cells -of_objects $pin] ne $drv} { lappend ext $pin } }
    if {[llength $ext] == 0} { error "RO macro: oscillator $g has no load outside its loop" }
    set parent [get_property PARENT $s4]
    set pfx [expr {$parent eq "" ? "" : "$parent/"}]
    create_cell -reference LUT1 ${pfx}ro_obuf_$g
    if {[llength [get_cells -quiet ${pfx}ro_obuf_$g]] != 1} { error "RO macro: could not create output buffer for oscillator $g" }
    set buf [get_cells ${pfx}ro_obuf_$g]
    set_property INIT 2'h2 $buf
    create_net ${pfx}ro_obuf_o_$g
    if {[llength [get_nets -quiet ${pfx}ro_obuf_o_$g]] != 1} { error "RO macro: could not create output net for oscillator $g" }
    set onet [get_nets ${pfx}ro_obuf_o_$g]
    foreach pin $ext { disconnect_net -objects $pin }
    connect_net -hier -net $onet -objects [concat [get_pins $buf/O] $ext]
    connect_net -hier -net $n4 -objects [get_pins $buf/I0]
    set_property DONT_TOUCH true $buf
    set_property BEL G6LUT $buf
    set_property LOC $s0 $buf
    set_property LOCK_PINS {I0:A6} $buf
    lappend gate_luts $buf
    set d0 [dict get $divs $g 0]
    set d1 [dict get $divs $g 1]
    foreach ff [list $d0 $d1] site [list $s0 $s1] ff_bel {HFF AFF} lut_bel {H6LUT A6LUT} {
        set inv [get_cells -of_objects [get_pins -leaf -filter {DIRECTION == OUT} -of_objects [get_nets -of_objects [get_pins $ff/D]]]]
        if {[llength $inv] != 1 || ![string match LUT* [get_property REF_NAME $inv]]} { error "RO macro: oscillator $g divider $ff D is driven by '$inv', expected one inverter LUT" }
        set_property BEL $ff_bel $ff
        set_property LOC $site $ff
        set_property BEL $lut_bel $inv
        set_property LOC $site $inv
        if {[llength [get_pins -filter {DIRECTION == IN} -of_objects $inv]] != 1} { error "RO macro: oscillator $g divider inverter $inv has more than one input" }
        set_property LOCK_PINS {I0:A6} $inv
        lappend gate_luts $ff $inv
    }
}
set pf [open $::out/ro_placement.csv w]
puts $pf "osc,pair,role,column_x,row_y,loop_slice,divider_slice"
for {set g 0} {$g < $n_osc} {incr g} {
    lassign [lindex $slots $g] x y s0 s1
    puts $pf "$g,[expr {$g / 2}],[expr {$g % 2 ? "b" : "a"}],$x,$y,$s0,$s1"
}
close $pf
set used [lrange $slots 0 [expr {$n_osc - 1}]]
set xs [lsort -integer -unique [lmap t $used {lindex $t 0}]]
set ys [lsort -integer [lmap t $used {lindex $t 1}]]
create_pblock pb_ro_puf
add_cells_to_pblock pb_ro_puf [concat $ro_luts $gate_luts]
foreach x $xs {
    resize_pblock pb_ro_puf -add "SLICE_X${x}Y[lindex $ys 0]:SLICE_X${x}Y[expr {[lindex $ys end] + 1}]"
}
set_property IS_SOFT FALSE [get_pblocks pb_ro_puf]
set_property EXCLUDE_PLACEMENT 1 [get_pblocks pb_ro_puf]
puts "RO macro: $n_osc oscillators in [llength $xs] CLEL_R columns X[lindex $xs 0]..X[lindex $xs end], rows Y[lindex $ys 0]..Y[lindex $ys end]; die rows Y0..Y$ymax; edge rows and clock-region rows 0, 29, 30, 59 skipped"
