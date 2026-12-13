set_property -dict { PACKAGE_PIN W5 IOSTANDARD LVCMOS33 } [get_ports sysclk]
create_clock -period 10.000 -name sysclk [get_ports sysclk]
set_property CONFIG_VOLTAGE 3.3 [current_design]
set_property CFGBVS VCCO [current_design]
