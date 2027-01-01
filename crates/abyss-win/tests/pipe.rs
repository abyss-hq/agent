#![cfg(windows)]
use abyss_win::{
    acl::elevated,
    pipe::{Clients, client_is_administrator, listen},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, ServerOptions},
};

fn name(test: &str) -> String {
    format!(r"\\.\pipe\abyss-win-{test}-{}", std::process::id())
}

#[tokio::test]
async fn nobody_can_take_the_place_of_an_instance() {
    let name = name("full");
    let pipes = listen(&name, Clients::Private, 2).unwrap();
    assert_eq!(pipes.len(), 2);
    assert!(listen(&name, Clients::Private, 2).is_err());
    assert!(ServerOptions::new().create(&name).is_err());
    drop(pipes);
    listen(&name, Clients::Private, 2).unwrap();
}

#[tokio::test]
async fn the_account_of_a_client_is_known_after_its_first_bytes() {
    for clients in [Clients::Private, Clients::Desktop] {
        let name = name(&format!("{clients:?}"));
        let mut pipe = listen(&name, clients, 1).unwrap().remove(0);
        let mut client = ClientOptions::new().open(&name).unwrap();
        pipe.connect().await.unwrap();
        client.write_all(b"a").await.unwrap();
        assert_eq!(pipe.read_u8().await.unwrap(), b'a');
        let administrator = client_is_administrator(&pipe).unwrap();
        assert!(administrator || !elevated());
    }
}
