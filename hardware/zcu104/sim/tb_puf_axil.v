`timescale 1ns/1ps
module tb_puf_axil;
    reg clk = 0, rstn = 0;
    always #5 clk = ~clk;
    reg [7:0] awaddr = 0, araddr = 0;
    reg awvalid = 0, wvalid = 0, bready = 1, arvalid = 0, rready = 1;
    reg [31:0] wdata = 0;
    wire awready, wready, bvalid, arready, rvalid;
    wire [1:0] bresp, rresp;
    wire [31:0] rdata;
    puf_axil #(.PUF_PAIRS(4), .IDX_W(2)) dut (
        .s_axi_aclk(clk), .s_axi_aresetn(rstn),
        .s_axi_awaddr(awaddr), .s_axi_awvalid(awvalid), .s_axi_awready(awready),
        .s_axi_wdata(wdata), .s_axi_wvalid(wvalid), .s_axi_wready(wready),
        .s_axi_bresp(bresp), .s_axi_bvalid(bvalid), .s_axi_bready(bready),
        .s_axi_araddr(araddr), .s_axi_arvalid(arvalid), .s_axi_arready(arready),
        .s_axi_rdata(rdata), .s_axi_rresp(rresp), .s_axi_rvalid(rvalid), .s_axi_rready(rready));
    task wr(input [7:0] a, input [31:0] d);
        begin
            @(posedge clk); awaddr <= a; wdata <= d; awvalid <= 1; wvalid <= 1;
            wait (awready && wready); @(posedge clk); awvalid <= 0; wvalid <= 0;
            wait (bvalid); @(posedge clk);
        end
    endtask
    task rd(input [7:0] a, output [31:0] d);
        begin
            @(posedge clk); araddr <= a; arvalid <= 1;
            wait (arready); @(posedge clk); arvalid <= 0;
            wait (rvalid); d = rdata; @(posedge clk);
        end
    endtask
    reg [31:0] v;
    integer p, fails;
    initial begin
        fails = 0;
        repeat (5) @(posedge clk); rstn = 1;
        rd(8'h1C, v); if (v !== 32'hC10DC0DE) begin fails = fails + 1; $display("ID %h", v); end
        rd(8'h00, v); if (v !== 4) begin fails = fails + 1; $display("pairs %0d", v); end
        wr(8'h18, 32'd60000); rd(8'h18, v); if (v !== 60000) begin fails = fails + 1; $display("window %0d", v); end
        for (p = 0; p < 4; p = p + 1) begin
            wr(8'h10, p);
            v = 0; while (!v[2]) rd(8'h04, v);
            rd(8'h14, v); $display("pair %0d diff %0d cnt %0d %0d", p, $signed(v), dut.u_puf.cnt_a, dut.u_puf.cnt_b);
        end
        rd(8'h20, v); if (v !== 4) begin fails = fails + 1; $display("reads %0d", v); end
        $display("FAILS %0d", fails);
        $finish;
    end
endmodule
