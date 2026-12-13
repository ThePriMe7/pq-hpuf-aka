proc ro_loop_nets {g} {
    global osc gate_of n_stage hess
    set nets {}
    for {set s 0} {$s < $n_stage} {incr s} { lappend nets [get_nets -of_objects [get_pins [dict get $osc $g $s]/O]] }
    if {!$hess} { lappend nets [get_nets -of_objects [get_pins [dict get $gate_of $g]/O]] }
    global extra_of
    if {[dict exists $extra_of $g]} { foreach n [dict get $extra_of $g] { lappend nets $n } }
    return $nets
}
set ref_nets [ro_loop_nets 0]
route_design -nets $ref_nets
set ref_routes {}
foreach n $ref_nets {
    set r [get_property ROUTE $n]
    if {$r eq ""} { error "RO route: reference net $n did not route" }
    lappend ref_routes $r
}
foreach n $ref_nets r $ref_routes { set_property FIXED_ROUTE $r $n }
for {set g 1} {$g < $n_osc} {incr g} {
    foreach n [ro_loop_nets $g] r $ref_routes { set_property FIXED_ROUTE $r $n }
}
puts "RO route: copied [llength $ref_routes] loop routes of oscillator 0 to [expr {$n_osc - 1}] oscillators"
proc ro_route_check {} {
    global n_osc ref_routes
    set bad 0
    for {set g 0} {$g < $n_osc} {incr g} {
        foreach n [ro_loop_nets $g] r $ref_routes {
            if {[get_property ROUTE $n] ne $r} {
                incr bad
                puts "RO route: oscillator $g net $n differs: [get_property ROUTE $n] vs reference $r"
            }
        }
    }
    if {$bad > 0} { error "RO route: $bad loop nets differ from oscillator 0 after routing" }
    puts "RO route: all [expr {$n_osc * [llength $ref_routes]}] loop nets match oscillator 0"
}
