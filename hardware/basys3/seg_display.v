module seg_display (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        mode_fingerprint,
    input  wire        done,
    input  wire [8:0]  pair_idx,
    input  wire signed [20:0] diff,
    output reg  [6:0]  seg,
    output reg         dp,
    output reg  [3:0]  an,
    output reg  [15:0] led
);
    reg [15:0] live;
    reg [15:0] signs;
    reg [23:0] blink;
    reg [17:0] scan;
    always @(posedge clk) begin
        if (!rst_n) begin
            live <= 16'd0;
            signs <= 16'd0;
            blink <= 24'd0;
            scan <= 18'd0;
        end else begin
            scan <= scan + 18'd1;
            if (blink != 24'd0) blink <= blink - 24'd1;
            if (done) begin
                live <= diff[15:0];
                blink <= 24'd5000000;
                if (pair_idx < 9'd16) signs[pair_idx[3:0]] <= ~diff[20] & (diff != 21'sd0);
            end
        end
    end
    wire [1:0]  digit = scan[17:16];
    wire        lit   = scan[15:14] == 2'b00;
    wire [15:0] value = mode_fingerprint ? signs : live;
    reg  [3:0]  nib;
    always @(*) begin
        case (digit)
            2'd0: nib = value[3:0];
            2'd1: nib = value[7:4];
            2'd2: nib = value[11:8];
            default: nib = value[15:12];
        endcase
    end
    reg [6:0] glyph;
    always @(*) begin
        case (nib)
            4'h0: glyph = 7'b1000000; 4'h1: glyph = 7'b1111001; 4'h2: glyph = 7'b0100100; 4'h3: glyph = 7'b0110000;
            4'h4: glyph = 7'b0011001; 4'h5: glyph = 7'b0010010; 4'h6: glyph = 7'b0000010; 4'h7: glyph = 7'b1111000;
            4'h8: glyph = 7'b0000000; 4'h9: glyph = 7'b0010000; 4'hA: glyph = 7'b0001000; 4'hB: glyph = 7'b0000011;
            4'hC: glyph = 7'b1000110; 4'hD: glyph = 7'b0100001; 4'hE: glyph = 7'b0000110; default: glyph = 7'b0001110;
        endcase
    end
    always @(posedge clk) begin
        seg <= glyph;
        dp  <= ~(digit == 2'd0 && blink != 24'd0);
        an  <= lit ? ~(4'b0001 << digit) : 4'b1111;
        led <= (scan[13:12] == 2'b00) ? signs : 16'd0;
    end
endmodule
