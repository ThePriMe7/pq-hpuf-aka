module ro_hess (
    input  wire en,
    output wire ro_out
);
    (* DONT_TOUCH = "TRUE", ALLOW_COMBINATORIAL_LOOPS = "TRUE" *) wire [2:0] node;
    (* DONT_TOUCH = "TRUE" *) LUT2 #(.INIT(4'h7)) u_nand (.O(node[0]), .I0(node[2]), .I1(en));
    (* DONT_TOUCH = "TRUE" *) LUT1 #(.INIT(2'h1)) u_inv1 (.O(node[1]), .I0(node[0]));
    (* DONT_TOUCH = "TRUE" *) LUT1 #(.INIT(2'h1)) u_inv2 (.O(node[2]), .I0(node[1]));
    assign ro_out = node[2];
endmodule
