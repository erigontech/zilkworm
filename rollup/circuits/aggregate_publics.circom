// n <= 33 keeps the sum below p
template GnosisNum2Bits(n) {
    signal input in;
    signal output out[n];
    var lc = 0;
    var e2 = 1;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        lc += out[i] * e2;
        e2 = e2 + e2;
    }
    lc === in;
}

template GnosisIsZero() {
    signal input in;
    signal output out;
    signal inv;
    inv <-- in != 0 ? 1 / in : 0;
    out <== 1 - in * inv;
    in * out === 0;
}

// 1 iff a < b, both below 2^32
template GnosisLess32() {
    signal input a;
    signal input b;
    signal output out;
    // bit 32 set iff a >= b
    signal bits[33] <== GnosisNum2Bits(33)(a + 4294967296 - b);
    out <== 1 - bits[32];
}

// u64 anchor < terminal, low limb first
template GnosisU64Less() {
    signal input a_lo;
    signal input a_hi;
    signal input t_lo;
    signal input t_hi;
    signal lt_hi <== GnosisLess32()(a_hi, t_hi);
    signal eq_hi <== GnosisIsZero()(a_hi - t_hi);
    signal lt_lo <== GnosisLess32()(a_lo, t_lo);
    signal tie_lt <== eq_hi * lt_lo;
    // lt_hi and eq_hi are exclusive
    lt_hi + tie_lt === 1;
}

template GnosisCheckPublics() {
    signal input p[64];

    p[0] === 0x474E5631;
    for (var i = 39; i < 64; i++) {
        p[i] === 0;
    }
    for (var i = 0; i < 39; i++) {
        _ <== GnosisNum2Bits(32)(p[i]);
    }
    GnosisU64Less()(p[3], p[4], p[21], p[22]);
}

// Both inputs share one chain id.
template GnosisFoldPublics() {
    signal input a_publics[64];
    signal input b_publics[64];
    signal output aggregated_publics[64];

    GnosisCheckPublics()(a_publics);
    GnosisCheckPublics()(b_publics);

    a_publics[1] === b_publics[1];
    a_publics[2] === b_publics[2];

    for (var i = 0; i < 8; i++) {
        a_publics[23 + i] === b_publics[5 + i];
        a_publics[31 + i] === b_publics[13 + i];
    }
    a_publics[21] === b_publics[3];
    a_publics[22] === b_publics[4];

    for (var i = 0; i < 21; i++) {
        aggregated_publics[i] <== a_publics[i];
    }
    for (var i = 21; i < 39; i++) {
        aggregated_publics[i] <== b_publics[i];
    }
    for (var i = 39; i < 64; i++) {
        aggregated_publics[i] <== 0;
    }
}

template AggregatePublics(nPublicsAgg) {
    assert(nPublicsAgg == 64);
    signal input a_publics[ZISK_PUBLICS()];
    signal input b_publics[ZISK_PUBLICS()];
    signal output aggregated_publics[nPublicsAgg];

    aggregated_publics <== GnosisFoldPublics()(a_publics, b_publics);
}
