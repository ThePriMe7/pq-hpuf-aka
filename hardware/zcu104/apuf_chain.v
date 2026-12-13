module apuf_chain #(
    parameter integer STAGES = 64
) (
    input  wire              launch,
    input  wire [STAGES-1:0] chal,
    input  wire [2*STAGES-1:0] cfg,
    input  wire              arb_clr,
    output wire              resp
);
`ifdef SIM
    reg r;
    always @(posedge launch or posedge arb_clr) r <= arb_clr ? 1'b0 : ^({chal, cfg});
    assign resp = r;
`else
    (* DONT_TOUCH = "TRUE" *) wire [STAGES:0] top;
    (* DONT_TOUCH = "TRUE" *) wire [STAGES:0] bot;
    assign top[0] = launch;
    assign bot[0] = launch;
    genvar i;
    generate
        for (i = 0; i < STAGES; i = i + 1) begin : stage
            (* DONT_TOUCH = "TRUE" *) LUT6 #(.INIT(64'hFF00CCCCF0F0AAAA)) u_top (
                .O(top[i+1]), .I0(top[i]), .I1(bot[i]), .I2(top[i]), .I3(bot[i]), .I4(cfg[2*i]), .I5(chal[i]));
            (* DONT_TOUCH = "TRUE" *) LUT6 #(.INIT(64'hFF00CCCCF0F0AAAA)) u_bot (
                .O(bot[i+1]), .I0(bot[i]), .I1(top[i]), .I2(bot[i]), .I3(top[i]), .I4(cfg[2*i+1]), .I5(chal[i]));
        end
    endgenerate
    (* DONT_TOUCH = "TRUE" *) FDCE u_arb (.Q(resp), .C(bot[STAGES]), .CE(1'b1), .CLR(arb_clr), .D(top[STAGES]));
`endif
endmodule
