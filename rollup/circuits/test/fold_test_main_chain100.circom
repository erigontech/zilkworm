pragma circom 2.1.0;

include "../aggregate_publics.circom";

function ZISK_PUBLICS() { return 64; }

component main = GnosisFoldPublics(100);
