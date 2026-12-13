module ro_toffoli #(
    parameter integer STAGES = 5,
    parameter [31:0] SIM_INC = 32'd1000000000
) (
`ifdef SIM
    input  wire clk,
`endif
    input  wire en,
    output wire ro_out
);
`ifdef SIM
    reg [31:0] phase;
    reg        q;
    always @(posedge clk) begin
        if (!en) begin
            phase <= 32'd0;
            q <= 1'b0;
        end else begin
            {q, phase} <= {1'b0, phase} + {1'b0, SIM_INC} + {32'd0, q};
        end
    end
    assign ro_out = q;
`else
    (* DONT_TOUCH = "TRUE", ALLOW_COMBINATORIAL_LOOPS = "TRUE" *) wire [STAGES-1:0] node;
    genvar i;
    generate
        for (i = 0; i < STAGES; i = i + 1) begin : stage
            wire c_in = (i == 0) ? (node[STAGES-1] & en) : node[i-1];
            (* DONT_TOUCH = "TRUE" *) LUT3 #(.INIT(8'h78)) u_toffoli (.O(node[i]), .I0(1'b1), .I1(1'b1), .I2(c_in));
        end
    endgenerate
    assign ro_out = node[STAGES-1];
`endif
endmodule
