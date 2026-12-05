use eez_payload_codec::{encode_container, SpanBlock};

fn blk(b: u8, extra: &[u8], txs: &[&[u8]]) -> SpanBlock {
    SpanBlock { beneficiary: [b; 20], extra_data: extra.to_vec(), transactions: txs.iter().map(|t| t.to_vec().into()).collect() }
}

fn from_file(path: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    let rid: u64 = text.split("\"rid\":").nth(1).unwrap().split(',').next().unwrap().trim().parse().unwrap();
    let mut blocks = Vec::new();
    for chunk in text.split("{\"beneficiary\":\"").skip(1) {
        let (ben, rest) = chunk.split_once("\",\"extra\":\"").unwrap();
        let (extra, rest) = rest.split_once("\",\"txs\":[").unwrap();
        let (txs, _) = rest.split_once(']').unwrap();
        let txs: Vec<Vec<u8>> = txs.split(',').filter(|t| !t.is_empty()).map(|t| hex::decode(t.trim_matches('"')).unwrap()).collect();
        let mut b = [0u8; 20];
        b.copy_from_slice(&hex::decode(ben).unwrap());
        blocks.push(SpanBlock { beneficiary: b, extra_data: hex::decode(extra).unwrap(), transactions: txs });
    }
    println!("{}", hex::encode(encode_container(rid, &blocks, &[]).unwrap()));
}

fn main() {
    if let Some(path) = std::env::args().nth(1) {
        from_file(&path);
        return;
    }
    let cases: Vec<(&str, u64, Vec<SpanBlock>)> = vec![
        ("empty6", 1, (0..6).map(|_| blk(0, &[], &[])).collect()),
        ("empty3", 1, (0..3).map(|_| blk(0, &[], &[])).collect()),
        ("txs", 7, vec![blk(0xaa, b"x", &[&[1, 2, 3], &[4]]), blk(0xaa, b"x", &[]), blk(0xbb, b"xy", &[&[5; 200]]), blk(0xbb, &[], &[])]),
        ("bigrun", 300, (0..130).map(|i| { let big = [9u8; 130]; if i == 5 { blk(1, &[7; 32], &[&big[..]]) } else { blk(1, &[7; 32], &[]) } }).collect()),
    ];
    for (name, rid, blocks) in cases {
        let out = encode_container(rid, &blocks, &[]).unwrap();
        println!("{} {} {}", name, rid, hex::encode(out));
    }
}
