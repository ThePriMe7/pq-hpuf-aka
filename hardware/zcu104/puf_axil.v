module puf_axil #(
    parameter integer PUF_PAIRS = 4096,
    parameter integer IDX_W = 12
) (
    (* X_INTERFACE_PARAMETER = "FREQ_HZ 100000000" *)
    input  wire        s_axi_aclk,
    input  wire        s_axi_aresetn,
    input  wire [7:0]  s_axi_awaddr,
    input  wire        s_axi_awvalid,
    output reg         s_axi_awready,
    input  wire [31:0] s_axi_wdata,
    input  wire        s_axi_wvalid,
    output reg         s_axi_wready,
    output wire [1:0]  s_axi_bresp,
    output reg         s_axi_bvalid,
    input  wire        s_axi_bready,
    input  wire [7:0]  s_axi_araddr,
    input  wire        s_axi_arvalid,
    output reg         s_axi_arready,
    output reg  [31:0] s_axi_rdata,
    output wire [1:0]  s_axi_rresp,
    output reg         s_axi_rvalid,
    input  wire        s_axi_rready
);
    localparam [31:0] ID = 32'hC10DC0DE;
    wire clk = s_axi_aclk;
    wire rst_n = s_axi_aresetn;
    reg        puf_start;
    reg [IDX_W-1:0] puf_idx;
    reg [23:0] window;
    wire       puf_done;
    wire signed [24:0] puf_diff;
    reg        done_sticky;
    reg [31:0] reads;

    ro_puf_array #(.N_PAIRS(PUF_PAIRS), .IDX_W(IDX_W), .CNT_W(24)) u_puf (
        .clk(clk), .rst_n(rst_n), .start(puf_start), .pair_idx(puf_idx), .window(window), .done(puf_done), .diff(puf_diff)
    );

    assign s_axi_bresp = 2'b00;
    assign s_axi_rresp = 2'b00;
    reg [7:0]  aw_l;
    reg [31:0] w_l;
    reg        aw_ok, w_ok;

    always @(posedge clk) begin
        if (!rst_n) begin
            s_axi_awready <= 1'b0; s_axi_wready <= 1'b0; s_axi_bvalid <= 1'b0;
            aw_ok <= 1'b0; w_ok <= 1'b0; aw_l <= 8'd0; w_l <= 32'd0;
            puf_start <= 1'b0; puf_idx <= {IDX_W{1'b0}}; window <= 24'd60000; done_sticky <= 1'b0; reads <= 32'd0;
        end else begin
            puf_start <= 1'b0;
            s_axi_awready <= 1'b0; s_axi_wready <= 1'b0;
            if (puf_done) begin done_sticky <= 1'b1; reads <= reads + 32'd1; end
            if (s_axi_awvalid && !aw_ok && !s_axi_awready) begin aw_l <= s_axi_awaddr; aw_ok <= 1'b1; s_axi_awready <= 1'b1; end
            if (s_axi_wvalid && !w_ok && !s_axi_wready) begin w_l <= s_axi_wdata; w_ok <= 1'b1; s_axi_wready <= 1'b1; end
            if (aw_ok && w_ok && !s_axi_bvalid) begin
                aw_ok <= 1'b0; w_ok <= 1'b0; s_axi_bvalid <= 1'b1;
                if (aw_l == 8'h10) begin puf_idx <= w_l[IDX_W-1:0]; puf_start <= 1'b1; done_sticky <= 1'b0; end
                if (aw_l == 8'h18) window <= (w_l[23:0] < 24'd16) ? 24'd16 : w_l[23:0];
            end
            if (s_axi_bvalid && s_axi_bready) s_axi_bvalid <= 1'b0;
        end
    end

    reg [1:0] rstate;
    reg [7:0] ar_l;
    always @(posedge clk) begin
        if (!rst_n) begin
            s_axi_arready <= 1'b0; s_axi_rvalid <= 1'b0; s_axi_rdata <= 32'd0; rstate <= 2'd0; ar_l <= 8'd0;
        end else begin
            s_axi_arready <= 1'b0;
            case (rstate)
                2'd0: if (s_axi_arvalid) begin ar_l <= s_axi_araddr; s_axi_arready <= 1'b1; rstate <= 2'd1; end
                2'd1: begin
                    case (ar_l)
                        8'h00: s_axi_rdata <= PUF_PAIRS;
                        8'h04: s_axi_rdata <= {29'd0, done_sticky, 2'b00};
                        8'h14: s_axi_rdata <= {{7{puf_diff[24]}}, puf_diff};
                        8'h18: s_axi_rdata <= {8'd0, window};
                        8'h1C: s_axi_rdata <= ID;
                        8'h20: s_axi_rdata <= reads;
                        default: s_axi_rdata <= 32'd0;
                    endcase
                    s_axi_rvalid <= 1'b1;
                    rstate <= 2'd2;
                end
                2'd2: if (s_axi_rready) begin s_axi_rvalid <= 1'b0; rstate <= 2'd0; end
                default: rstate <= 2'd0;
            endcase
        end
    end
endmodule
