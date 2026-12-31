use abyss_proxy::{Access, Accounts, DomainList, Egress, Site, User};
use std::{collections::HashSet, sync::Arc};
use uuid::Uuid;

#[test]
fn duplicate_credentials_do_not_replace_the_active_table() {
    let first = User {
        id: "one".into(),
        uuid: Uuid::new_v4(),
        password: Some("first".into()),
        expires_at: None,
    };
    let second = User {
        id: "two".into(),
        uuid: Uuid::new_v4(),
        password: Some("second".into()),
        expires_at: None,
    };
    let table = Accounts::new(Access {
        users: vec![first.clone()],
        ..Default::default()
    })
    .unwrap();
    for invalid in [
        User {
            id: first.id.clone(),
            ..second.clone()
        },
        User {
            uuid: first.uuid,
            ..second.clone()
        },
        User {
            password: first.password.clone(),
            ..second.clone()
        },
        User {
            password: Some(String::new()),
            ..second.clone()
        },
    ] {
        assert!(
            table
                .replace(Access {
                    users: vec![first.clone(), invalid],
                    ..Default::default()
                })
                .is_err()
        );
        assert!(table.contains(first.uuid));
        assert!(!table.contains(second.uuid));
    }
}

#[test]
fn rules_follow_device_order_and_domain_boundaries() {
    let policy = Egress {
        sites: vec![
            Site {
                exact: HashSet::from(["keep.example.org".into()]),
                ..Default::default()
            },
            Site {
                refuse: true,
                names: HashSet::from(["example.org".into()]),
                devices: Some(HashSet::from(["alice".into()])),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert!(!policy.refuses("alice", "keep.example.org"));
    assert!(policy.refuses("alice", "apps.EXAMPLE.org."));
    assert!(!policy.refuses("bob", "apps.example.org"));
    assert!(!policy.refuses("alice", "notexample.org"));
}

#[test]
fn hosts_and_list_local_exceptions() {
    let rules = DomainList::parse(
        "||domain.test^\n@@|keep.domain.test^|\n||com^\n0.0.0.0 bad.test # comment\n\
         1.2.3.4 relocated.test\n||ads.test^$third-party",
    );
    assert_eq!(rules.len(), 2);
    let policy = Egress {
        sites: vec![Site {
            refuse: true,
            lists: vec![Arc::new(rules)],
            ..Default::default()
        }],
        ..Default::default()
    };
    for name in ["ads.domain.test", "bad.test", "domain.test"] {
        assert!(policy.refuses("device", name));
    }
    for name in [
        "keep.domain.test",
        "safe.com",
        "relocated.test",
        "ads.test",
        "sub.bad.test",
    ] {
        assert!(!policy.refuses("device", name));
    }
}

#[test]
fn updates_reject_empty_and_shrunken_lists_before_replacement() {
    let data = b"first.example\nsecond.example\nsecond.example";
    assert_eq!(DomainList::parse_update(data, 4).unwrap().len(), 2);
    assert_eq!(DomainList::parse_update(data, 5).err(), Some("shrunk"));
    assert_eq!(DomainList::parse_update(b"! no names", 0).err(), Some("empty"));
    assert_eq!(
        DomainList::parse_update(&vec![0; DomainList::MAX_BYTES + 1], 0).err(),
        Some("too_large")
    );
}

#[test]
fn downloaded_cosmetic_filters_and_invalid_zones_do_not_block_domains() {
    let rules = DomainList::parse(
        "ads.example##.banner\n||tracker.example^$third-party\n@@other.example\nhost.23\n\
         ||Good.Example^\ngood.example\n@@||safe.good.example^",
    );
    assert_eq!(rules.len(), 1);
    let policy = Egress {
        sites: vec![Site {
            refuse: true,
            lists: vec![Arc::new(rules)],
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(policy.refuses("a", "images.good.example"));
    for host in [
        "ads.example",
        "tracker.example",
        "other.example",
        "host.23",
        "img.safe.good.example",
    ] {
        assert!(!policy.refuses("a", host), "{host}");
    }
    assert!(!policy.refuses("a", &format!("{}good.example", "a.".repeat(2048))));
}

#[test]
fn invalid_policy_is_rejected_before_switching_live_access() {
    let table = Accounts::new(Access::default()).unwrap();
    for egress in [
        Egress {
            ip_version: "ipv5".into(),
            ..Default::default()
        },
        Egress {
            dns: vec!["http://dns.test".into()],
            ..Default::default()
        },
        Egress {
            dns: vec!["dns.test".into()],
            ..Default::default()
        },
        Egress {
            sites: vec![Site::default(); 65],
            ..Default::default()
        },
    ] {
        assert!(
            table
                .replace(Access {
                    egress,
                    ..Default::default()
                })
                .is_err()
        );
    }
}
