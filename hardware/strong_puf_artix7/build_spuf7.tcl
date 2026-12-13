set here [file dirname [file normalize [info script]]]
set out [lindex $argv 0]
set part [lindex $argv 1]
set xdc [lindex $argv 2]
set ap_x_min [expr {[llength $argv] > 3 ? [lindex $argv 3] : 2}]
if {![file exists $here/$xdc]} { error "constraint file missing: $here/$xdc" }
file mkdir $out
set_msg_config -id {Synth 8-5396} -new_severity INFO
set_param tcl.collectionResultDisplayLimit 0
create_project -in_memory -part $part
set_property target_language Verilog [current_project]
create_ip -name jtag_axi -vendor xilinx.com -library ip -module_name jtag_axi_0 -dir $out
set_property -dict [list CONFIG.PROTOCOL {2} CONFIG.M_AXI_DATA_WIDTH {32} CONFIG.M_AXI_ADDR_WIDTH {32}] [get_ips jtag_axi_0]
generate_target all [get_ips jtag_axi_0]
synth_ip [get_ips jtag_axi_0]
read_verilog $here/../zcu104/apuf_chain.v
read_verilog $here/../zcu104/spuf_axil.v
read_verilog $here/spuf7_top.v
read_xdc $here/$xdc
synth_design -top spuf7_top
source $here/apuf_place7.tcl
opt_design
place_design
route_design
report_utilization -file $out/util.rpt
report_timing_summary -file $out/timing.rpt
report_drc -file $out/drc.rpt
report_route_status -file $out/route_status.rpt
report_methodology -file $out/methodology.rpt
write_bitstream -force $out/spuf7.bit
