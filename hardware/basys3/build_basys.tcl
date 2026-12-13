set here [file dirname [file normalize [info script]]]
set out [lindex $argv 0]
set part [expr {[llength $argv] > 1 ? [lindex $argv 1] : "xc7a35tcpg236-1"}]
set pairs [expr {[llength $argv] > 2 ? [lindex $argv 2] : 486}]
set ro_kind [expr {[llength $argv] > 3 ? [lindex $argv 3] : "toffoli"}]
if {$ro_kind ni {toffoli hess}} { error "build: RO kind '$ro_kind' is not toffoli or hess" }
set ro_x_min 0
file mkdir $out
set_msg_config -id {Synth 8-5396} -new_severity INFO
set_msg_config -id {Place 30-568} -new_severity INFO
set_param tcl.collectionResultDisplayLimit 0
create_project -in_memory -part $part
set_property target_language Verilog [current_project]
create_ip -name jtag_axi -vendor xilinx.com -library ip -module_name jtag_axi_0 -dir $out
set_property -dict [list CONFIG.PROTOCOL {2} CONFIG.M_AXI_DATA_WIDTH {32} CONFIG.M_AXI_ADDR_WIDTH {32}] [get_ips jtag_axi_0]
generate_target all [get_ips jtag_axi_0]
synth_ip [get_ips jtag_axi_0]
foreach f {ro_toffoli.v ro_hess.v ro_puf_array_div.v axil_puf.v seg_display.v basys_top.v} { read_verilog $here/$f }
read_xdc $here/basys3.xdc
synth_design -top basys_top -generic PUF_PAIRS=$pairs {*}[expr {$ro_kind eq "hess" ? {-verilog_define RO_HESS} : {}}]
source $here/ro_place.tcl
opt_design
place_design
source $here/ro_route.tcl
route_design
ro_route_check
report_utilization -file $out/util.rpt
report_timing_summary -file $out/timing.rpt
report_power -file $out/power.rpt
report_bus_skew -file $out/bus_skew.rpt
report_drc -file $out/drc.rpt
report_route_status -file $out/route_status.rpt
set_property SEVERITY {Warning} [get_drc_checks LUTLP-1]
write_bitstream -force $out/basys_puf.bit
