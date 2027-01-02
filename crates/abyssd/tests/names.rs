//! What the agent answers for the names of the Mesh.
use abyss_protocol::DeviceMap;
use abyssd::names::{Names, SERVER};
use serde_json::{Value, json};
use std::net::Ipv4Addr;

const A: u16 = 1;
const PTR: u16 = 12;
const AAAA: u16 = 28;
const HTTPS: u16 = 65;

fn names(change: impl FnOnce(&mut Value)) -> Names {
    let mut map: Value = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    change(&mut map);
    Names::new(&serde_json::from_value::<DeviceMap>(map).unwrap())
}

fn query(name: &str, kind: u16) -> Vec<u8> {
    let mut out = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.bytes());
    }
    out.push(0);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1]);
    out
}

/// The code of an answer and the data of its record, if there is one.
fn read(query: &[u8], answer: &[u8]) -> (u8, Option<Vec<u8>>) {
    assert_eq!(answer[..2], query[..2], "another query");
    assert_eq!(
        answer[2], 0x85,
        "an authoritative answer that keeps the wish for recursion"
    );
    assert_eq!(answer[12..query.len()], query[12..], "another question");
    let record = match answer[6..8] {
        [0, 0] => None,
        [0, 1] => {
            let record = &answer[query.len()..];
            assert_eq!(record[..2], [0xc0, 12]);
            assert_eq!(record[2..4], query[query.len() - 4..query.len() - 2]);
            let len = usize::from(u16::from_be_bytes([record[10], record[11]]));
            Some(record[12..12 + len].to_vec())
        }
        _ => panic!("several records"),
    };
    (answer[3] & 15, record)
}

fn ask(names: &Names, name: &str, kind: u16) -> Option<(u8, Option<Vec<u8>>)> {
    let query = query(name, kind);
    names.answer(&query).map(|answer| read(&query, &answer))
}

#[test]
fn answers_for_this_device_and_its_peers() {
    let names = names(|_| {});
    assert_eq!(names.suffix(), "abyss.internal");
    let own = Some((0, Some(vec![100, 71, 18, 40])));
    assert_eq!(ask(&names, "laptop.abyss.internal", A), own);
    assert_eq!(ask(&names, "LapTop.Abyss.INTERNAL", A), own);
    assert_eq!(
        ask(&names, "desktop.abyss.internal", A),
        Some((0, Some(vec![100, 83, 4, 17])))
    );
    // The name exists, so an application goes on with IPv4.
    for kind in [AAAA, HTTPS] {
        assert_eq!(ask(&names, "desktop.abyss.internal", kind), Some((0, None)));
    }
    assert_eq!(ask(&names, "abyss.internal", A), Some((0, None)));
}

#[test]
fn unknown_names_of_the_mesh_end_here_and_others_do_not() {
    let names = names(|_| {});
    for name in ["printer.abyss.internal", "www.desktop.abyss.internal"] {
        assert_eq!(ask(&names, name, A), Some((3, None)), "{name}");
    }
    for name in ["example.com", "notabyss.internal", "internal", "desktop"] {
        assert_eq!(ask(&names, name, A), None, "{name}");
    }
    assert_eq!(ask(&Names::default(), "desktop.abyss.internal", A), None);
}

#[test]
fn an_address_leads_back_to_the_name() {
    let names = names(|_| {});
    let (code, record) = ask(&names, "17.4.83.100.in-addr.arpa", PTR).unwrap();
    assert_eq!(
        (code, record),
        (0, Some(b"\x07desktop\x05abyss\x08internal\0".to_vec()))
    );
    assert_eq!(ask(&names, "18.4.83.100.in-addr.arpa", PTR), Some((3, None)));
    // Only 100.64.0.0/10 is the Mesh.
    assert_eq!(ask(&names, "17.4.128.100.in-addr.arpa", PTR), None);
    assert_eq!(ask(&names, "1.1.1.1.in-addr.arpa", PTR), None);
}

#[test]
fn the_panel_can_choose_the_suffix() {
    let names = names(|map| map["dns"] = json!({"suffix":"mesh.example.com"}));
    assert_eq!(
        ask(&names, "desktop.mesh.example.com", A),
        Some((0, Some(vec![100, 83, 4, 17])))
    );
    assert_eq!(ask(&names, "desktop.abyss.internal", A), None);
    assert_eq!(ask(&names, "www.example.com", A), None);
}

#[test]
fn a_damaged_query_gets_no_answer() {
    let names = names(|_| {});
    let whole = query("desktop.abyss.internal", A);
    for len in 0..whole.len() {
        assert_eq!(names.answer(&whole[..len]), None, "{len} bytes");
    }
    // An answer, and a name that points to itself.
    let mut answer = whole.clone();
    answer[2] |= 0x80;
    assert_eq!(names.answer(&answer), None);
    let mut pointer = whole;
    pointer[12] = 0xc0;
    assert_eq!(names.answer(&pointer), None);
}

#[test]
fn keeps_the_extension_of_a_modern_resolver() {
    let names = names(|_| {});
    let mut query = query("desktop.abyss.internal", A);
    query[11] = 1;
    query.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let answer = names.answer(&query).unwrap();
    assert_eq!(answer[10..12], [0, 1]);
    assert_eq!(answer[answer.len() - 11..][..3], [0, 0, 41]);
}

fn packet(payload: &[u8], to: Ipv4Addr, port: u16) -> Vec<u8> {
    let total = (28 + payload.len()) as u16;
    let mut out = vec![0x45, 0];
    out.extend(total.to_be_bytes());
    out.extend([0, 0, 0, 0, 64, 17, 0, 0, 100, 71, 18, 40]);
    out.extend(to.octets());
    out.extend(40_000_u16.to_be_bytes());
    out.extend(port.to_be_bytes());
    out.extend((total - 20).to_be_bytes());
    out.extend([0, 0]);
    out.extend(payload);
    out
}

#[test]
fn replies_to_a_packet_at_its_address() {
    let names = names(|_| {});
    let query = query("desktop.abyss.internal", A);
    let sent = packet(&query, SERVER, 53);
    let reply = names.reply(&sent).unwrap();
    assert_eq!(usize::from(u16::from_be_bytes([reply[2], reply[3]])), reply.len());
    assert_eq!(
        usize::from(u16::from_be_bytes([reply[24], reply[25]])),
        reply.len() - 20
    );
    assert_eq!((&reply[12..16], &reply[16..20]), (&sent[16..20], &sent[12..16]));
    assert_eq!((&reply[20..22], &reply[22..24]), (&sent[22..24], &sent[20..22]));
    let sum: u32 = reply[..20]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff, "wrong checksum");
    assert_eq!(read(&query, &reply[28..]), (0, Some(vec![100, 83, 4, 17])));
}

#[test]
fn leaves_other_packets_alone() {
    let names = names(|_| {});
    let query = query("desktop.abyss.internal", A);
    let whole = packet(&query, SERVER, 53);
    for len in 0..whole.len() {
        assert_eq!(names.reply(&whole[..len]), None, "{len} bytes");
    }
    assert_eq!(names.reply(&packet(&query, SERVER, 80)), None);
    assert_eq!(names.reply(&packet(&query, Ipv4Addr::new(100, 83, 4, 17), 53)), None);
    let mut fragment = whole.clone();
    fragment[6] = 0x20;
    assert_eq!(names.reply(&fragment), None);
    let mut short = whole;
    short[25] = 4;
    assert_eq!(names.reply(&short), None);
    // A name of somebody else is refused, so that the system asks there.
    let other = names
        .reply(&packet(&self::query("example.com", A), SERVER, 53))
        .unwrap();
    assert_eq!(other[28 + 3] & 15, 5);
}
