set bit [lindex $argv 0]
set vec [lindex $argv 1]
set out [lindex $argv 2]
set repeats [expr {[llength $argv] > 3 ? [lindex $argv 3] : 11}]
set passes [expr {[llength $argv] > 4 ? [lindex $argv 4] : 2}]
foreach f [list [string map {PART basys3} $bit] [string map {PART nexys} $bit] $vec] { if {![file exists $f]} { error "input missing: $f" } }
set cfgs {}
set chals {}
set fv [open $vec r]
while {[gets $fv line] >= 0} {
    set w [split $line " "]
    if {[lindex $w 0] eq "cfg"} { lappend cfgs [lrange $w 1 end] } else { lappend chals [lrange $w 1 2] }
}
close $fv
proc wr {axi a d} {
    set old [get_hw_axi_txns -quiet w]
    if {[llength $old] > 0} { delete_hw_axi_txn $old }
    create_hw_axi_txn w $axi -type write -address [format %08x $a] -data $d -len 1
    run_hw_axi -quiet [get_hw_axi_txns w]
}
proc rd {axi a} {
    set old [get_hw_axi_txns -quiet r]
    if {[llength $old] > 0} { delete_hw_axi_txn $old }
    create_hw_axi_txn r $axi -type read -address [format %08x $a] -len 1
    run_hw_axi -quiet [get_hw_axi_txns r]
    return [expr 0x[get_property DATA [get_hw_axi_txns r]]]
}
open_hw_manager
connect_hw_server -allow_non_jtag
set targets [get_hw_targets]
if {[llength $targets] == 0} { error "no JTAG targets found" }
file mkdir [file dirname $out]
set fh [open $out w]
puts $fh "target,device,config,pass,block,word,bits"
set boards 0
foreach t $targets {
    current_hw_target $t
    open_hw_target
    set devs [get_hw_devices -quiet xc7a*]
    if {[llength $devs] != 1} { puts "SKIP target=[get_property NAME $t]"; close_hw_target; continue }
    set dev [lindex $devs 0]
    set part [get_property PART $dev]
    set bitf [string map [list PART [expr {[string match xc7a35t* $part] ? "basys3" : "nexys"}]] $bit]
    if {![file exists $bitf]} { error "bitstream missing for $part: $bitf" }
    current_hw_device $dev
    set_property PROGRAM.FILE $bitf $dev
    set_property PROBES.FILE {} $dev
    program_hw_devices $dev
    refresh_hw_device $dev
    set axi [lindex [get_hw_axis] 0]
    reset_hw_axi $axi
    set id [format %08X [rd $axi 0x00]]
    if {$id ne "5BF0C0DE"} { error "target [get_property NAME $t]: ID $id, expected 5BF0C0DE" }
    set tname [get_property NAME $t]
    set nb [expr {[llength $chals] / 256}]
    for {set c 0} {$c < [llength $cfgs]} {incr c} {
        set k 0
        foreach w [lindex $cfgs $c] { wr $axi [expr {0x40 + 4 * $k}] $w; incr k }
        for {set p 0} {$p < $passes} {incr p} {
            for {set b 0} {$b < $nb} {incr b} {
                for {set i 0} {$i < 256} {incr i} {
                    lassign [lindex $chals [expr {$b * 256 + $i}]] lo hi
                    wr $axi [expr {0x800 + 8 * $i}] $lo
                    wr $axi [expr {0x804 + 8 * $i}] $hi
                }
                wr $axi 0x20 [format %08x [expr {($repeats << 16) | 256}]]
                set s 8
                while {$s & 8} { set s [rd $axi 0x04] }
                if {[rd $axi 0x24] != 256} { error "target $tname: burst incomplete" }
                for {set j 0} {$j < 8} {incr j} { puts $fh "$tname,$part,$c,$p,$b,$j,[format %08x [rd $axi [expr {0x400 + 4 * $j}]]]" }
            }
        }
    }
    flush $fh
    incr boards
    puts "BOARD $tname $part done"
    close_hw_target
}
close $fh
if {$boards == 0} { error "no board read" }
puts "READ DONE boards=$boards"
