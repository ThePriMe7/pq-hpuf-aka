proc ro_loop_nets {g} {
    global osc gate_of
    set nets {}
    for {set s 0} {$s < 5} {incr s} { lappend nets [get_nets -of_objects [get_pins [dict get $osc $g $s]/O]] }
    lappend nets [get_nets -of_objects [get_pins [dict get $gate_of $g]/O]]
    global extra_of
    if {[dict exists $extra_of $g]} { foreach n [dict get $extra_of $g] { lappend nets $n } }
    return $nets
}
set ro_ref [expr {$n_osc / 2 + 1}]
set ref_nets [ro_loop_nets $ro_ref]
route_design -nets $ref_nets
set ref_routes {}
foreach n $ref_nets {
    set r [get_property ROUTE $n]
    if {$r eq ""} { error "RO route: reference net $n did not route" }
    lappend ref_routes $r
}
foreach n $ref_nets r $ref_routes { set_property FIXED_ROUTE $r $n }
set ro_copy_failed {}
for {set g 0} {$g < $n_osc} {incr g} {
    if {$g == $ro_ref} { continue }
    foreach n [ro_loop_nets $g] r $ref_routes {
        if {[catch {set_property FIXED_ROUTE $r $n} msg]} {
            lappend ro_copy_failed $g
            break
        }
    }
}
set ff [open $::out/ro_route_copy_failed.csv w]
puts $ff "osc,pair"
foreach g $ro_copy_failed { puts $ff "$g,[expr {$g / 2}]" }
close $ff
if {[llength $ro_copy_failed] > 0.02 * $n_osc} { error "RO route: copy failed for [llength $ro_copy_failed] of $n_osc oscillators" }
puts "RO route: copied [llength $ref_routes] loop routes of oscillator $ro_ref to [expr {$n_osc - 1 - [llength $ro_copy_failed]}] oscillators; [llength $ro_copy_failed] could not take the copy (listed in ro_route_copy_failed.csv)"
proc ro_norm {r} {
    regsub -all {INT_X\d+Y\d+/} $r "" r
    return $r
}
proc ro_route_check {} {
    global n_osc
    set ref_final [lmap n [ro_loop_nets $::ro_ref] {ro_norm [get_property ROUTE $n]}]
    set bad 0
    for {set g 0} {$g < $n_osc} {incr g} {
        if {$g in $::ro_copy_failed} { continue }
        foreach n [ro_loop_nets $g] r $ref_final {
            set got [ro_norm [get_property ROUTE $n]]
            if {$got ne $r} {
                incr bad
                if {$bad <= 20} { puts "RO route: oscillator $g net $n differs from oscillator $::ro_ref: $got vs reference $r" }
            }
        }
    }
    set fp [open $::out/ro_reference_routes.txt w]
    foreach n [ro_loop_nets $::ro_ref] { puts $fp "$n [get_property ROUTE $n]" }
    close $fp
    if {$bad > 0} {
        foreach g [list $::ro_ref 0 19] {
            foreach n [ro_loop_nets $g] {
                set pins [lmap p [get_pins -leaf -of_objects $n] {format "%s@%s" $p [get_property BEL [get_cells -of_objects [get_pins $p]]]}]
                puts "RO route diag: oscillator $g net $n pins: $pins"
            }
        }
        write_checkpoint -force $::out/routed_route_check_failed.dcp
        error "RO route: $bad loop nets differ from oscillator $::ro_ref after routing"
    }
    puts "RO route: all [expr {($n_osc - [llength $::ro_copy_failed]) * [llength $::ref_routes]}] loop nets of [expr {$n_osc - [llength $::ro_copy_failed]}] oscillators equal oscillator $::ro_ref after full routing (tile coordinates removed)"
}
