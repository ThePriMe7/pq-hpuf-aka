`timescale 1ns/1ps
module tb_spuf_axil;
    reg clk = 0, rstn = 0;
    always #5 clk = ~clk;
    reg [11:0] awaddr = 0, araddr = 0;
    reg awvalid = 0, wvalid = 0, bready = 1, arvalid = 0, rready = 1;
    reg [31:0] wdata = 0;
    wire awready, wready, bvalid, arready, rvalid;
    wire [1:0] bresp, rresp;
    wire [31:0] rdata;
    spuf_axil dut (
        .s_axi_aclk(clk), .s_axi_aresetn(rstn),
        .s_axi_awaddr(awaddr), .s_axi_awvalid(awvalid), .s_axi_awready(awready),
        .s_axi_wdata(wdata), .s_axi_wvalid(wvalid), .s_axi_wready(wready),
        .s_axi_bresp(bresp), .s_axi_bvalid(bvalid), .s_axi_bready(bready),
        .s_axi_araddr(araddr), .s_axi_arvalid(arvalid), .s_axi_arready(arready),
        .s_axi_rdata(rdata), .s_axi_rresp(rresp), .s_axi_rvalid(rvalid), .s_axi_rready(rready));
    task wr(input [11:0] a, input [31:0] d);
        begin
            @(posedge clk); awaddr <= a; wdata <= d; awvalid <= 1; wvalid <= 1;
            wait (awready && wready); @(posedge clk); awvalid <= 0; wvalid <= 0;
            wait (bvalid); @(posedge clk);
        end
    endtask
    task rd(input [11:0] a, output [31:0] d);
        begin
            @(posedge clk); araddr <= a; arvalid <= 1;
            wait (arready); @(posedge clk); arvalid <= 0;
            wait (rvalid); d = rdata; @(posedge clk);
        end
    endtask
    reg [31:0] v, w;
    integer fails, n;
    initial begin
        fails = 0;
        repeat (5) @(posedge clk); rstn = 1;
        rd(8'h00, v); if (v !== 32'h5BF0C0DE) begin fails = fails + 1; $display("ID %h", v); end
        rd(8'h1C, v); if (v !== 32'h0440) begin fails = fails + 1; $display("shape %h", v); end
        wr(8'h08, 32'h00000001); wr(8'h0C, 32'h0);
        wr(8'h10, 32'd9);
        v = 0; while (!v[2]) rd(8'h04, v);
        rd(8'h14, v); $display("chal odd: ones %0d of %0d", v[8:0], v[16:9]); if (v[8:0] !== 9'd0 && v[8:0] !== 9'd9) fails = fails + 1;
        n = v[8:0];
        wr(8'h40, 32'h00000001);
        wr(8'h10, 32'd9);
        v = 0; while (!v[2]) rd(8'h04, v);
        rd(8'h14, v); $display("after cfg write: ones %0d of %0d", v[8:0], v[16:9]); if (v[16:9] !== 9) fails = fails + 1;
        rd(8'h18, w); $display("raw %b", w[3:0]); if ((^w[3:0]) !== (v[8:0] == 9'd9)) fails = fails + 1;
        for (n = 0; n < 40; n = n + 1) begin wr(12'h800 + 8 * n, n * 32'h9E3779B9); wr(12'h804 + 8 * n, ~n); end
        wr(12'h020, {8'd0, 8'd3, 7'd0, 9'd37});
        v = 32'h8; while (v[3]) rd(12'h004, v);
        rd(12'h024, w); if (w !== 32'd37) begin fails = fails + 1; $display("burst count %0d", w); end
        rd(12'h400, v); rd(12'h404, w);
        $display("burst bits %h %h", w, v);
        if (v !== 32'hFFFFFFFF || w !== 32'h0000001F) fails = fails + 1;
        wr(12'h040, 32'h00000000);
        wr(12'h020, {8'd0, 8'd3, 7'd0, 9'd37});
        v = 32'h8; while (v[3]) rd(12'h004, v);
        rd(12'h400, v); rd(12'h404, w);
        $display("burst bits, cfg parity 0: %h %h", w, v);
        if (v !== 32'h0 || w !== 32'h0) fails = fails + 1;
        wr(12'h020, 32'd300);
        rd(12'h004, v); if (v[3]) begin fails = fails + 1; $display("burst of 300 accepted"); end
        $display("FAILS %0d", fails);
        $finish;
    end
endmodule
