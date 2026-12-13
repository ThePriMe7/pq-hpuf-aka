module heat_axil #(
    parameter integer BANKS = 8,
    parameter integer PER_BANK = 1024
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
    localparam [31:0] ID = 32'h4EA7C0DE;
    wire clk = s_axi_aclk;
    reg [BANKS-1:0] en;
    (* ASYNC_REG = "TRUE" *) reg [BANKS-1:0] en_q;
    always @(posedge clk) en_q <= en;

    genvar b, i;
    generate
        for (b = 0; b < BANKS; b = b + 1) begin : bank
            for (i = 0; i < PER_BANK; i = i + 1) begin : ro
                (* DONT_TOUCH = "TRUE" *) wire loop;
                (* DONT_TOUCH = "TRUE" *) LUT2 #(.INIT(4'b0100)) u_inv (.O(loop), .I0(loop), .I1(en_q[b]));
            end
        end
    endgenerate

    assign s_axi_bresp = 2'b00;
    assign s_axi_rresp = 2'b00;
    reg [7:0] aw_l;
    reg [31:0] w_l;
    reg aw_ok, w_ok;
    always @(posedge clk) begin
        if (!s_axi_aresetn) begin
            s_axi_awready <= 1'b0; s_axi_wready <= 1'b0; s_axi_bvalid <= 1'b0;
            aw_ok <= 1'b0; w_ok <= 1'b0; aw_l <= 8'd0; w_l <= 32'd0; en <= {BANKS{1'b0}};
        end else begin
            s_axi_awready <= 1'b0; s_axi_wready <= 1'b0;
            if (s_axi_awvalid && !aw_ok && !s_axi_awready) begin aw_l <= s_axi_awaddr; aw_ok <= 1'b1; s_axi_awready <= 1'b1; end
            if (s_axi_wvalid && !w_ok && !s_axi_wready) begin w_l <= s_axi_wdata; w_ok <= 1'b1; s_axi_wready <= 1'b1; end
            if (aw_ok && w_ok && !s_axi_bvalid) begin
                aw_ok <= 1'b0; w_ok <= 1'b0; s_axi_bvalid <= 1'b1;
                if (aw_l == 8'h04) en <= w_l[BANKS-1:0];
            end
            if (s_axi_bvalid && s_axi_bready) s_axi_bvalid <= 1'b0;
        end
    end

    reg [1:0] rstate;
    reg [7:0] ar_l;
    always @(posedge clk) begin
        if (!s_axi_aresetn) begin
            s_axi_arready <= 1'b0; s_axi_rvalid <= 1'b0; s_axi_rdata <= 32'd0; rstate <= 2'd0; ar_l <= 8'd0;
        end else begin
            s_axi_arready <= 1'b0;
            case (rstate)
                2'd0: if (s_axi_arvalid) begin ar_l <= s_axi_araddr; s_axi_arready <= 1'b1; rstate <= 2'd1; end
                2'd1: begin
                    case (ar_l)
                        8'h00: s_axi_rdata <= ID;
                        8'h04: s_axi_rdata <= {{(32-BANKS){1'b0}}, en};
                        8'h08: s_axi_rdata <= BANKS * PER_BANK;
                        default: s_axi_rdata <= 32'd0;
                    endcase
                    s_axi_rvalid <= 1'b1; rstate <= 2'd2;
                end
                2'd2: if (s_axi_rready) begin s_axi_rvalid <= 1'b0; rstate <= 2'd0; end
                default: rstate <= 2'd0;
            endcase
        end
    end
endmodule
