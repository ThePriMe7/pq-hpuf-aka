set here [file dirname [file normalize [info script]]]
set out [file normalize [lindex $argv 0]]
set pairs [expr {[llength $argv] > 1 ? [lindex $argv 1] : 2048}]
set jobs [expr {[llength $argv] > 2 ? [lindex $argv 2] : 2}]
set heater [expr {[llength $argv] > 3 ? [lindex $argv 3] : 0}]
set idx_w [expr {int(ceil(log($pairs) / log(2)))}]
set ro_x_min 8
set ro_x_skip {48}
set part xczu7ev-ffvc1156-2-e
file mkdir $out
set_param general.maxThreads $jobs
set_param tcl.collectionResultDisplayLimit 0
set_param messaging.defaultLimit 100000
set_msg_config -id {Synth 8-5396} -new_severity INFO
set_msg_config -id {Place 30-568} -new_severity INFO
create_project -force zcu_puf $out/proj -part $part
set_property board_part [lindex [lsort [get_board_parts -quiet *zcu104*]] end] [current_project]
if {[get_property board_part [current_project]] eq ""} { error "ZCU104 board part not found" }
set_property target_language Verilog [current_project]
add_files [list $here/ro_toffoli.v $here/ro_puf_array_div.v $here/puf_axil.v $here/apuf_chain.v $here/spuf_axil.v $here/heat_axil.v]
update_compile_order -fileset sources_1
create_bd_design zcu_puf
set ps [create_bd_cell -type ip -vlnv xilinx.com:ip:zynq_ultra_ps_e zynq_ps]
apply_bd_automation -rule xilinx.com:bd_rule:zynq_ultra_ps_e -config {apply_board_preset "1"} $ps
set_property -dict [list CONFIG.PSU__USE__M_AXI_GP0 {1} CONFIG.PSU__USE__M_AXI_GP1 {0} CONFIG.PSU__USE__M_AXI_GP2 {0} \
    CONFIG.PSU__FPGA_PL0_ENABLE {1} CONFIG.PSU__CRL_APB__PL0_REF_CTRL__FREQMHZ {100}] $ps
set puf [create_bd_cell -type module -reference puf_axil puf]
set_property -dict [list CONFIG.PUF_PAIRS $pairs CONFIG.IDX_W $idx_w] $puf
apply_bd_automation -rule xilinx.com:bd_rule:axi4 -config [list Clk_master {/zynq_ps/pl_clk0 (100 MHz)} Clk_slave {Auto} Clk_xbar {Auto} \
    Master {/zynq_ps/M_AXI_HPM0_FPD} Slave {/puf/s_axi} ddr_seg {Auto} intc_ip {New AXI SmartConnect} master_apm {0}] [get_bd_intf_pins puf/s_axi]
set spuf [create_bd_cell -type module -reference spuf_axil spuf]
apply_bd_automation -rule xilinx.com:bd_rule:axi4 -config [list Clk_master {/zynq_ps/pl_clk0 (100 MHz)} Clk_slave {Auto} Clk_xbar {Auto} \
    Master {/zynq_ps/M_AXI_HPM0_FPD} Slave {/spuf/s_axi} ddr_seg {Auto} intc_ip {Auto} master_apm {0}] [get_bd_intf_pins spuf/s_axi]
set sseg [get_bd_addr_segs -of_objects [get_bd_addr_spaces zynq_ps/Data] -filter {NAME =~ *spuf*}]
if {[llength $sseg] != 1} { error "strong PUF address segment not created" }
set_property offset 0xA0010000 $sseg
set_property range 4K $sseg
set seg [get_bd_addr_segs -of_objects [get_bd_addr_spaces zynq_ps/Data] -filter {NAME =~ *puf* && NAME !~ *spuf*}]
if {[llength $seg] != 1} { error "PUF address segment not created" }
set_property offset 0xA0000000 $seg
set_property range 4K $seg
if {$heater} {
    set heat [create_bd_cell -type module -reference heat_axil heat]
    apply_bd_automation -rule xilinx.com:bd_rule:axi4 -config [list Clk_master {/zynq_ps/pl_clk0 (100 MHz)} Clk_slave {Auto} Clk_xbar {Auto} \
        Master {/zynq_ps/M_AXI_HPM0_FPD} Slave {/heat/s_axi} ddr_seg {Auto} intc_ip {Auto} master_apm {0}] [get_bd_intf_pins heat/s_axi]
    set hseg [get_bd_addr_segs -of_objects [get_bd_addr_spaces zynq_ps/Data] -filter {NAME =~ *heat*}]
    if {[llength $hseg] != 1} { error "heater address segment not created" }
    set_property offset 0xA0020000 $hseg
    set_property range 4K $hseg
}
validate_bd_design
save_bd_design
set bd [get_files zcu_puf.bd]
set_property synth_checkpoint_mode None $bd
generate_target all $bd
make_wrapper -files $bd -top
add_files -norecurse [file normalize $out/proj/zcu_puf.gen/sources_1/bd/zcu_puf/hdl/zcu_puf_wrapper.v]
set_property top zcu_puf_wrapper [current_fileset]
update_compile_order -fileset sources_1
synth_design -top zcu_puf_wrapper -part $part
source $here/ro_place_us.tcl
set ap_x_min 92
source $here/apuf_place.tcl
opt_design
place_design
source $here/ro_route.tcl
route_design
ro_route_check
report_utilization -file $out/util.rpt
report_timing_summary -file $out/timing.rpt
report_power -file $out/power.rpt
report_drc -file $out/drc.rpt
report_route_status -file $out/route_status.rpt
report_methodology -file $out/methodology.rpt
report_timing -from [get_cells -hier -filter {NAME =~ *spuf*u_chain/stage[0]*}] -max_paths 8 -file $out/apuf_paths.rpt
set_property SEVERITY {Warning} [get_drc_checks LUTLP-1]
write_bitstream -force $out/zcu_puf.bit
set hwh [glob -nocomplain $out/proj/zcu_puf.gen/sources_1/bd/zcu_puf/hw_handoff/zcu_puf.hwh]
if {[llength $hwh] != 1} { error "hardware handoff file not found" }
file copy -force [lindex $hwh 0] $out/zcu_puf.hwh
write_checkpoint -force $out/routed.dcp
puts "BUILD DONE pairs=$pairs idx_w=$idx_w"
