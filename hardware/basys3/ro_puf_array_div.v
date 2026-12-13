module ro_puf_array #(
    parameter integer N_PAIRS = 510,
    parameter integer IDX_W = 9,
    parameter integer CNT_W = 20,
    parameter integer WINDOW = 60000,
    parameter integer PRESCALE_W = 2,
    parameter integer SEED = 1
) (
    input  wire                    clk,
    input  wire                    rst_n,
    input  wire                    start,
    input  wire [IDX_W-1:0]        pair_idx,
    output reg                     done,
    output reg  signed [CNT_W:0]   diff
);
    localparam S_IDLE = 2'd0, S_RUN = 2'd1, S_SETTLE = 2'd2;
    reg [1:0]  state;
    reg [15:0] timer;
    reg [IDX_W-1:0] sel;
    wire [2*N_PAIRS-1:0] ro;
    reg  [2*N_PAIRS-1:0] en_vec;

    genvar g;
    generate
        for (g = 0; g < 2 * N_PAIRS; g = g + 1) begin : osc
            localparam [63:0] MIX = SEED * 64'd2654435761 + g * 64'd40503;
            localparam [31:0] INC = 32'd700000000 + MIX % 64'd60000000;
            (* clock_buffer_type = "none" *) wire ro_fast;
            (* DONT_TOUCH = "TRUE" *) reg div0 = 1'b0;
            (* DONT_TOUCH = "TRUE" *) reg div1 = 1'b0;
`ifdef RO_HESS
            ro_hess u_ro (.en(en_vec[g]), .ro_out(ro_fast));
`else
            ro_toffoli #(.SIM_INC(INC)) u_ro (
`ifdef SIM
                .clk(clk),
`endif
                .en(en_vec[g]), .ro_out(ro_fast));
`endif
            always @(posedge ro_fast) div0 <= ~div0;
            always @(posedge div0) div1 <= ~div1;
`ifdef RO_HESS
            (* DONT_TOUCH = "TRUE" *) reg div2 = 1'b0;
            (* DONT_TOUCH = "TRUE" *) reg div3 = 1'b0;
            always @(posedge div1) div2 <= ~div2;
            always @(posedge div2) div3 <= ~div3;
            assign ro[g] = div3;
`else
            assign ro[g] = div1;
`endif
        end
    endgenerate

    (* clock_buffer_type = "none" *) wire ro_a = ro[{sel, 1'b0}];
    (* clock_buffer_type = "none" *) wire ro_b = ro[{sel, 1'b1}];
    reg [PRESCALE_W-1:0] pre_a = {PRESCALE_W{1'b0}};
    reg [PRESCALE_W-1:0] pre_b = {PRESCALE_W{1'b0}};
    (* ASYNC_REG = "TRUE" *) reg [2:0] sync_a, sync_b;
    reg [CNT_W-1:0] cnt_a, cnt_b;

    always @(posedge ro_a) pre_a <= pre_a + 1'b1;
    always @(posedge ro_b) pre_b <= pre_b + 1'b1;

    always @(posedge clk) begin
        sync_a <= {sync_a[1:0], pre_a[PRESCALE_W-1]};
        sync_b <= {sync_b[1:0], pre_b[PRESCALE_W-1]};
    end

    integer k;
    always @(posedge clk) begin
        if (!rst_n) begin
            state <= S_IDLE;
            done <= 1'b0;
            en_vec <= {2*N_PAIRS{1'b0}};
            cnt_a <= {CNT_W{1'b0}};
            cnt_b <= {CNT_W{1'b0}};
            timer <= 16'd0;
            sel <= {IDX_W{1'b0}};
            diff <= {(CNT_W+1){1'b0}};
        end else begin
            done <= 1'b0;
            case (state)
                S_IDLE: if (start) begin
                    sel <= pair_idx;
                    cnt_a <= {CNT_W{1'b0}};
                    cnt_b <= {CNT_W{1'b0}};
                    timer <= 16'd0;
                    for (k = 0; k < 2 * N_PAIRS; k = k + 1)
                        en_vec[k] <= (k[IDX_W:1] == pair_idx);
                    state <= S_RUN;
                end
                S_RUN: begin
                    if (sync_a[2] & ~sync_a[1]) cnt_a <= cnt_a + 1'b1;
                    if (sync_b[2] & ~sync_b[1]) cnt_b <= cnt_b + 1'b1;
                    timer <= timer + 16'd1;
                    if (timer == WINDOW[15:0] - 16'd1) begin
                        en_vec <= {2*N_PAIRS{1'b0}};
                        state <= S_SETTLE;
                        timer <= 16'd0;
                    end
                end
                S_SETTLE: begin
                    timer <= timer + 16'd1;
                    if (timer == 16'd4) begin
                        diff <= $signed({1'b0, cnt_a}) - $signed({1'b0, cnt_b});
                        done <= 1'b1;
                        state <= S_IDLE;
                    end
                end
                default: state <= S_IDLE;
            endcase
        end
    end
endmodule
