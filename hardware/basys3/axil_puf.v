module axil_puf #(
    parameter integer PUF_PAIRS = 510
) (
    input  wire        clk,
    input  wire        rst_n,
    input  wire [7:0]  awaddr,
    input  wire        awvalid,
    output reg         awready,
    input  wire [8:0]  wdata,
    input  wire        wvalid,
    output reg         wready,
    output reg  [1:0]  bresp,
    output reg         bvalid,
    input  wire        bready,
    input  wire [7:0]  araddr,
    input  wire        arvalid,
    output reg         arready,
    output reg  [31:0] rdata,
    output reg  [1:0]  rresp,
    output reg         rvalid,
    input  wire        rready,
    output wire        puf_done_o,
    output wire [8:0]  puf_idx_o,
    output wire signed [20:0] puf_diff_o
);
    reg        puf_start;
    reg [8:0]  puf_idx;
    wire       puf_done;
    wire signed [20:0] puf_diff;
    reg        puf_done_sticky;
    ro_puf_array #(.N_PAIRS(PUF_PAIRS), .IDX_W(9)) u_puf (
        .clk(clk), .rst_n(rst_n), .start(puf_start), .pair_idx(puf_idx), .done(puf_done), .diff(puf_diff)
    );

    assign puf_done_o = puf_done;
    assign puf_idx_o = puf_idx;
    assign puf_diff_o = puf_diff;
    reg [7:0]  aw_l;
    reg        aw_ok, w_ok;
    reg [8:0]  w_l;

    always @(posedge clk) begin
        if (!rst_n) begin
            awready <= 1'b0; wready <= 1'b0; bvalid <= 1'b0; bresp <= 2'b00;
            aw_ok <= 1'b0; w_ok <= 1'b0;
            puf_start <= 1'b0; puf_idx <= 9'd0; puf_done_sticky <= 1'b0;
        end else begin
            puf_start <= 1'b0;
            awready <= 1'b0; wready <= 1'b0;
            if (puf_done) puf_done_sticky <= 1'b1;
            if (awvalid && !aw_ok && !awready) begin aw_l <= awaddr; aw_ok <= 1'b1; awready <= 1'b1; end
            if (wvalid && !w_ok && !wready) begin w_l <= wdata; w_ok <= 1'b1; wready <= 1'b1; end
            if (aw_ok && w_ok && !bvalid) begin
                aw_ok <= 1'b0; w_ok <= 1'b0; bvalid <= 1'b1;
                if (aw_l == 8'h10) begin puf_idx <= w_l; puf_start <= 1'b1; puf_done_sticky <= 1'b0; end
            end
            if (bvalid && bready) bvalid <= 1'b0;
        end
    end

    reg [1:0] rstate;
    reg [7:0]  ar_l;
    always @(posedge clk) begin
        if (!rst_n) begin
            arready <= 1'b0; rvalid <= 1'b0; rresp <= 2'b00; rstate <= 2'd0;
        end else begin
            arready <= 1'b0;
            case (rstate)
                2'd0: if (arvalid) begin ar_l <= araddr; arready <= 1'b1; rstate <= 2'd1; end
                2'd1: rstate <= 2'd2;
                2'd2: begin
                    rvalid <= 1'b1;
                    case (ar_l)
                        8'h04: rdata <= {28'd0, 1'b0, puf_done_sticky, 2'b00};
                        8'h14: rdata <= {{11{puf_diff[20]}}, puf_diff};
                        8'h1C: rdata <= 32'hC10DC0DE;
                        default: rdata <= 32'd0;
                    endcase
                    rstate <= 2'd3;
                end
                2'd3: if (rready) begin rvalid <= 1'b0; rstate <= 2'd0; end
            endcase
        end
    end
endmodule
