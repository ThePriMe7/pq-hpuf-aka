module basys_top #(
    parameter integer PUF_PAIRS = 510
) (
    input  wire sysclk,
    input  wire sw0,
    output wire [6:0] seg,
    output wire dp,
    output wire [3:0] an,
    output wire [15:0] led
);
    wire puf_done;
    wire [8:0] puf_idx;
    wire signed [20:0] puf_diff;
    wire aresetn;
    wire [31:0] awaddr, araddr, wdata, rdata;
    wire awvalid, awready, wvalid, wready, bvalid, bready, arvalid, arready, rvalid, rready;
    wire [1:0] bresp, rresp;
    wire [3:0] wstrb;
    wire [2:0] awprot, arprot;
    reg [7:0] por = 8'd0;
    always @(posedge sysclk) if (!por[7]) por <= por + 8'd1;
    assign aresetn = por[7];

    jtag_axi_0 u_jtag (
        .aclk(sysclk), .aresetn(aresetn),
        .m_axi_awaddr(awaddr), .m_axi_awprot(awprot), .m_axi_awvalid(awvalid), .m_axi_awready(awready),
        .m_axi_wdata(wdata), .m_axi_wstrb(wstrb), .m_axi_wvalid(wvalid), .m_axi_wready(wready),
        .m_axi_bresp(bresp), .m_axi_bvalid(bvalid), .m_axi_bready(bready),
        .m_axi_araddr(araddr), .m_axi_arprot(arprot), .m_axi_arvalid(arvalid), .m_axi_arready(arready),
        .m_axi_rdata(rdata), .m_axi_rresp(rresp), .m_axi_rvalid(rvalid), .m_axi_rready(rready)
    );

    axil_puf #(.PUF_PAIRS(PUF_PAIRS)) u_dut (
        .clk(sysclk), .rst_n(aresetn),
        .awaddr(awaddr[7:0]), .awvalid(awvalid), .awready(awready),
        .wdata(wdata[8:0]), .wvalid(wvalid), .wready(wready), .bresp(bresp), .bvalid(bvalid), .bready(bready),
        .araddr(araddr[7:0]), .arvalid(arvalid), .arready(arready),
        .rdata(rdata), .rresp(rresp), .rvalid(rvalid), .rready(rready),
        .puf_done_o(puf_done), .puf_idx_o(puf_idx), .puf_diff_o(puf_diff)
    );

    seg_display u_seg (
        .clk(sysclk), .rst_n(aresetn), .mode_fingerprint(sw0), .done(puf_done),
        .pair_idx(puf_idx), .diff(puf_diff), .seg(seg), .dp(dp), .an(an), .led(led)
    );
endmodule
