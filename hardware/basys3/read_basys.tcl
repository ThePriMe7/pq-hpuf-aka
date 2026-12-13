set bit [lindex $argv 0]
set out [lindex $argv 1]
set reads [expr {[llength $argv] > 2 ? [lindex $argv 2] : 30}]
set pairs [expr {[llength $argv] > 3 ? [lindex $argv 3] : 486}]
if {![file exists $bit]} { error "bitstream missing: $bit" }
file mkdir [file dirname $out]
open_hw_manager
connect_hw_server -allow_non_jtag
set targets [get_hw_targets]
if {[llength $targets] == 0} { error "no JTAG targets found" }
set fh [open $out w]
puts $fh "target,device,read,pair,diff"
proc wr {axi a d} {
    set old [get_hw_axi_txns -quiet w]
    if {[llength $old] > 0} { delete_hw_axi_txn $old }
    create_hw_axi_txn w $axi -type write -address [format %08x $a] -data [format %08x $d] -len 1
    run_hw_axi -quiet [get_hw_axi_txns w]
}
proc rd {axi a} {
    set old [get_hw_axi_txns -quiet r]
    if {[llength $old] > 0} { delete_hw_axi_txn $old }
    create_hw_axi_txn r $axi -type read -address [format %08x $a] -len 1
    run_hw_axi -quiet [get_hw_axi_txns r]
    return [expr 0x[get_property DATA [get_hw_axi_txns r]]]
}
set done_boards 0
foreach t $targets {
    current_hw_target $t
    open_hw_target
    set devs [get_hw_devices -quiet xc7a35t*]
    if {[llength $devs] != 1} {
        puts "SKIP target=[get_property NAME $t] devices=[get_hw_devices -quiet]"
        close_hw_target
        continue
    }
    set dev [lindex $devs 0]
    current_hw_device $dev
    set_property PROGRAM.FILE $bit $dev
    set_property PROBES.FILE {} $dev
    program_hw_devices $dev
    refresh_hw_device $dev
    set axi [lindex [get_hw_axis] 0]
    reset_hw_axi $axi
    set id [format %08X [rd $axi 0x1C]]
    if {$id ne "C10DC0DE"} { error "target [get_property NAME $t]: ID $id, expected C10DC0DE" }
    set tname [get_property NAME $t]
    for {set r 0} {$r < $reads} {incr r} {
        for {set p 0} {$p < $pairs} {incr p} {
            wr $axi 0x10 $p
            set w 0
            while {([rd $axi 0x4] & 4) == 0} {
                if {[incr w] > 1000} { error "target $tname pair $p: done bit never set" }
            }
            set d [rd $axi 0x14]
            if {$d > 0x7FFFFFFF} { set d [expr {$d - 0x100000000}] }
            puts $fh "$tname,[get_property NAME $dev],$r,$p,$d"
        }
        flush $fh
        puts "READ target=$tname read=[expr {$r + 1}]/$reads"
    }
    incr done_boards
    close_hw_target
}
close $fh
if {$done_boards == 0} { error "no xc7a35t board was read" }
puts "RESULT boards=$done_boards reads=$reads pairs=$pairs csv=$out"
