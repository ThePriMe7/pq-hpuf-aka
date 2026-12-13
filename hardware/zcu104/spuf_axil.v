module spuf_axil #(
    parameter integer STAGES = 64,
    parameter integer CHAINS = 4
) (
    (* X_INTERFACE_PARAMETER = "FREQ_HZ 100000000" *)
    input  wire        s_axi_aclk,
    input  wire        s_axi_aresetn,
    input  wire [11:0] s_axi_awaddr,
    input  wire        s_axi_awvalid,
    output reg         s_axi_awready,
    input  wire [31:0] s_axi_wdata,
    input  wire        s_axi_wvalid,
    output reg         s_axi_wready,
    output wire [1:0]  s_axi_bresp,
    output reg         s_axi_bvalid,
    input  wire        s_axi_bready,
    input  wire [11:0] s_axi_araddr,
    input  wire        s_axi_arvalid,
    output reg         s_axi_arready,
    output reg  [31:0] s_axi_rdata,
    output wire [1:0]  s_axi_rresp,
    output reg         s_axi_rvalid,
    input  wire        s_axi_rready
);
    localparam [31:0] ID = 32'h5BF0C0DE;
    localparam integer CFG_W = 2 * STAGES * CHAINS;
    localparam integer HOLD = 64;
    wire clk = s_axi_aclk;
    wire rst_n = s_axi_aresetn;
    reg [STAGES-1:0] chal;
    reg [CFG_W-1:0] cfg;
    reg launch, arb_clr, busy, done;
    reg [7:0] repeats, left;
    reg [8:0] ones;
    reg [CHAINS-1:0] last;
    reg [7:0] timer;
    reg [1:0] phase;
    reg fin, fin_maj;
    reg [STAGES-1:0] cmem [0:255];
    reg [255:0] rbits;
    reg bursting, bwait;
    reg [8:0] bidx, bcount;
    wire [CHAINS-1:0] arb;
    (* ASYNC_REG = "TRUE" *) reg [CHAINS-1:0] s1, s2;

    genvar c;
    generate
        for (c = 0; c < CHAINS; c = c + 1) begin : chain
            apuf_chain #(.STAGES(STAGES)) u_chain (
                .launch(launch), .chal(chal), .cfg(cfg[2*STAGES*c +: 2*STAGES]), .arb_clr(arb_clr), .resp(arb[c]));
        end
    endgenerate

    always @(posedge clk) begin
        s1 <= arb;
        s2 <= s1;
    end

    assign s_axi_bresp = 2'b00;
    assign s_axi_rresp = 2'b00;
    reg [11:0] aw_l;
    reg [31:0] w_l;
    reg aw_ok, w_ok, start;
    integer k;

    always @(posedge clk) begin
        if (!rst_n) begin
            s_axi_awready <= 1'b0; s_axi_wready <= 1'b0; s_axi_bvalid <= 1'b0;
            aw_ok <= 1'b0; w_ok <= 1'b0; aw_l <= 12'd0; w_l <= 32'd0; start <= 1'b0;
            chal <= {STAGES{1'b0}}; cfg <= {CFG_W{1'b0}}; repeats <= 8'd1;
            bursting <= 1'b0; bwait <= 1'b0; bidx <= 9'd0; bcount <= 9'd0; rbits <= 256'd0;
        end else begin
            start <= 1'b0;
            s_axi_awready <= 1'b0; s_axi_wready <= 1'b0;
            if (s_axi_awvalid && !aw_ok && !s_axi_awready) begin aw_l <= s_axi_awaddr; aw_ok <= 1'b1; s_axi_awready <= 1'b1; end
            if (s_axi_wvalid && !w_ok && !s_axi_wready) begin w_l <= s_axi_wdata; w_ok <= 1'b1; s_axi_wready <= 1'b1; end
            if (aw_ok && w_ok && !s_axi_bvalid) begin
                aw_ok <= 1'b0; w_ok <= 1'b0; s_axi_bvalid <= 1'b1;
                if (aw_l == 12'h008) chal[31:0] <= w_l;
                if (aw_l == 12'h00C) chal[63:32] <= w_l;
                if (aw_l == 12'h010 && !busy && !bursting) begin repeats <= (w_l[7:0] == 8'd0) ? 8'd1 : w_l[7:0]; start <= 1'b1; end
                if (aw_l == 12'h020 && !busy && !bursting && w_l[8:0] != 9'd0 && w_l[8:0] <= 9'd256) begin
                    repeats <= (w_l[23:16] == 8'd0) ? 8'd1 : w_l[23:16];
                    bursting <= 1'b1; bwait <= 1'b0; bidx <= 9'd0; bcount <= w_l[8:0]; rbits <= 256'd0;
                end
                for (k = 0; k < CFG_W / 32; k = k + 1)
                    if (aw_l == 12'h040 + 4 * k) cfg[32*k +: 32] <= w_l;
                if (aw_l[11] && !aw_l[2]) cmem[aw_l[10:3]][31:0] <= w_l;
                if (aw_l[11] && aw_l[2]) cmem[aw_l[10:3]][63:32] <= w_l;
            end
            if (bursting && !bwait && !aw_ok) begin chal <= cmem[bidx[7:0]]; start <= 1'b1; bwait <= 1'b1; end
            if (bursting && bwait && fin) begin
                rbits[bidx[7:0]] <= fin_maj;
                bwait <= 1'b0;
                bidx <= bidx + 9'd1;
                if (bidx + 9'd1 == bcount) bursting <= 1'b0;
            end
            if (s_axi_bvalid && s_axi_bready) s_axi_bvalid <= 1'b0;
        end
    end

    always @(posedge clk) begin
        if (!rst_n) begin
            launch <= 1'b0; arb_clr <= 1'b1; busy <= 1'b0; done <= 1'b0;
            left <= 8'd0; ones <= 9'd0; timer <= 8'd0; phase <= 2'd0; last <= {CHAINS{1'b0}};
            fin <= 1'b0; fin_maj <= 1'b0;
        end else if (start) begin
            fin <= 1'b0;
            busy <= 1'b1; done <= 1'b0; left <= repeats; ones <= 9'd0;
            launch <= 1'b0; arb_clr <= 1'b1; timer <= 8'd0; phase <= 2'd0;
        end else if (busy) begin
            fin <= 1'b0;
            timer <= timer + 8'd1;
            if (timer == HOLD - 1) begin
                timer <= 8'd0;
                case (phase)
                    2'd0: begin arb_clr <= 1'b0; phase <= 2'd1; end
                    2'd1: begin launch <= 1'b1; phase <= 2'd2; end
                    2'd2: begin
                        ones <= ones + {8'd0, ^s2};
                        last <= s2;
                        launch <= 1'b0;
                        arb_clr <= 1'b1;
                        phase <= 2'd0;
                        if (left == 8'd1) begin
                            busy <= 1'b0; done <= 1'b1; fin <= 1'b1;
                            fin_maj <= ({ones + {8'd0, ^s2}, 1'b0} > {2'b00, repeats});
                        end
                        left <= left - 8'd1;
                    end
                    default: phase <= 2'd0;
                endcase
            end
        end else begin
            fin <= 1'b0;
        end
    end

    reg [1:0] rstate;
    reg [11:0] ar_l;
    always @(posedge clk) begin
        if (!rst_n) begin
            s_axi_arready <= 1'b0; s_axi_rvalid <= 1'b0; s_axi_rdata <= 32'd0; rstate <= 2'd0; ar_l <= 12'd0;
        end else begin
            s_axi_arready <= 1'b0;
            case (rstate)
                2'd0: if (s_axi_arvalid) begin ar_l <= s_axi_araddr; s_axi_arready <= 1'b1; rstate <= 2'd1; end
                2'd1: begin
                    if (ar_l[11:5] == 7'h20) s_axi_rdata <= rbits[32*ar_l[4:2] +: 32];
                    else case (ar_l)
                        12'h000: s_axi_rdata <= ID;
                        12'h004: s_axi_rdata <= {28'd0, bursting, done, busy, 1'b0};
                        12'h014: s_axi_rdata <= {15'd0, repeats, ones};
                        12'h018: s_axi_rdata <= {28'd0, last};
                        12'h01C: s_axi_rdata <= {16'd0, CHAINS[7:0], STAGES[7:0]};
                        12'h024: s_axi_rdata <= {23'd0, bidx};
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
