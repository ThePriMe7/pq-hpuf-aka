# Hardware

Vivado 2025.2. Every oscillator is the same hard macro, and the loop route of one reference oscillator is copied to all others; a build fails if any loop route differs.

| Folder | Device | Build |
|---|---|---|
| `zcu104/` | XCZU7EV | `vivado -mode batch -source build_zcu104.tcl -tclargs <out> [pairs=2048] [threads=2] [heater=0]` |
| `basys3/` | XC7A35T | `vivado -mode batch -source build_basys.tcl -tclargs <out> xc7a35tcpg236-1 486 [toffoli\|hess]` |
| `strong_puf_artix7/` | XC7A35T, XC7A100T | `vivado -mode batch -source build_spuf7.tcl -tclargs <out> <part> <basys3.xdc\|nexys4ddr.xdc>` |

`hess` selects the three-stage comparison cell of Hesselbarth et al. (HOST 2018).

## Key-root registers (`puf_axil`, `axil_puf`)

| Offset | Content |
|---|---|
| 0x00 | number of pairs (`puf_axil`) |
| 0x04 | status, bit 2 = done |
| 0x10 | pair select and start |
| 0x14 | count difference |
| 0x18 | counting window in cycles (`puf_axil`) |
| 0x1C | ID 0xC10DC0DE |

On the ZCU104 the key root is at 0xA0000000, the strong PUF at 0xA0010000 and the optional heater at 0xA0020000.

## Reading the Artix-7 boards over JTAG

```bash
vivado -mode batch -source basys3/read_basys.tcl -tclargs <bit> <out.csv> [reads=30] [pairs=486]
python strong_puf_artix7/make_vectors.py 1024 2 41 vectors.txt
vivado -mode batch -source strong_puf_artix7/read_spuf7.tcl -tclargs <bit with PART in the name> vectors.txt <out.csv>
```

`PART` in the bitstream name is replaced by `basys3` or `nexys` for each connected board.

Synthesis reports one timing loop per ring oscillator, and the design-rule check reports the combinational rings and their divider clocks (LUTLP-2, PDRC-153, PLHOLDVIO-2). These follow from the oscillators.

`zcu104/sim/` holds two testbenches for the register maps; compile with `-d SIM`.
