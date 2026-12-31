# Changelog

## [0.2.0](https://github.com/abyss-hq/agent/compare/v0.1.0...v0.2.0) (2026-12-31)


### Features

* **cli:** pages with colors and marks, and a dialogue for joining ([cd703b4](https://github.com/abyss-hq/agent/commit/cd703b4ef7507048ead6d8d9b5667c6c873366fd))
* **cli:** the look of the panel, where only a state has a color ([dde599a](https://github.com/abyss-hq/agent/commit/dde599a599944418a62e383eea9ad7162652622c))

## 0.1.0 (2026-12-31)


### Features

* **abyssd:** an exit for the internet with a kill switch ([a337cde](https://github.com/abyss-hq/agent/commit/a337cde8b8280c92daed2ee897a86fa127d4b9f1))
* **abyssd:** one program for machines and computers ([23b24b2](https://github.com/abyss-hq/agent/commit/23b24b2fdc7d37379b74ae0b22c87d2ed335011f))
* **core:** listeners for both address families, and the progress of a busy connection ([cf085fe](https://github.com/abyss-hq/agent/commit/cf085fef790ecc74344c01c96fa7dbab615ce1f1))
* **core:** private state that survives a crash in the middle of a write ([e669885](https://github.com/abyss-hq/agent/commit/e669885d7f46c8b1420f8669fabc6e3efa4eb988))
* **core:** reach public addresses only, and try the next one when the first is silent ([5a3b13d](https://github.com/abyss-hq/agent/commit/5a3b13ddae9e20070d8371b18d7b93e266f707a4))
* **device:** lanes to the relays and direct paths between computers ([ae80960](https://github.com/abyss-hq/agent/commit/ae80960cca37a0793bb1b1e5cd07af6ca4bfcb79))
* **installer:** install, update and remove the service on Linux and macOS ([70d02d5](https://github.com/abyss-hq/agent/commit/70d02d568e7c7c6786a52b3e206772ef590ac699))
* **mesh:** one AmneziaWG session for all paths of a peer ([d67ab15](https://github.com/abyss-hq/agent/commit/d67ab158f7fca45a2db35bcb224681f24c297d5f))
* **mesh:** probes choose the path to a peer ([e4e5bf6](https://github.com/abyss-hq/agent/commit/e4e5bf6216f81f0644ae102cce8d6856b8573d54))
* **mesh:** rules for ports, and the connections that they opened ([4f7b920](https://github.com/abyss-hq/agent/commit/4f7b92009b94a101bcfe23f03481fd2c7138a3fb))
* **node:** a relay for packets that it cannot read ([89424ff](https://github.com/abyss-hq/agent/commit/89424ffa94c4aa4df1736614497967657b6c7307))
* **node:** Edge serves the links of users with certificates of its own ([27e2715](https://github.com/abyss-hq/agent/commit/27e271528fdc5631c0a85ed16f67364bfac9430a))
* **node:** forward TCP and UDP to another node ([6221642](https://github.com/abyss-hq/agent/commit/6221642eb6224c665d43cf6121d7fea8063a9abf))
* **panel:** join a machine or a computer with a key or a code ([7d6efba](https://github.com/abyss-hq/agent/commit/7d6efba8eb39e7192fad4a706a8b9ed23393290a))
* **portmap:** ask the router for a UDP port with PCP, NAT-PMP or UPnP ([dfe03f0](https://github.com/abyss-hq/agent/commit/dfe03f007344ec491a62061b7c5dee2d37d8ffbb))
* **protocol:** a signed map tells a computer whom it may reach ([d5c39dd](https://github.com/abyss-hq/agent/commit/d5c39dd516c056f866052387b157b11bba28e95d))
* **protocol:** the node API, version 1 ([26c7955](https://github.com/abyss-hq/agent/commit/26c7955cc00064defdf0d089bb9071724d859c73))
* **protocol:** the types of the node API come from its schemas ([62b28a0](https://github.com/abyss-hq/agent/commit/62b28a012b36830264ad1c0e571fd848aa3e0160))
* **proxy:** Hysteria 2, also without a domain ([2481c6a](https://github.com/abyss-hq/agent/commit/2481c6a7286e70163afd3ef600e9089d62da53f0))
* **proxy:** VLESS over REALITY with Vision, gRPC and XHTTP ([dbfeea9](https://github.com/abyss-hq/agent/commit/dbfeea973ff680d8fad717a5a5b0bb0769960003))
* **wire:** frames, registration and probes of the mesh ([a63a1bb](https://github.com/abyss-hq/agent/commit/a63a1bb03f0432930e4de8ea552ce44ad0ac286a))
* **wire:** one writer for each lane, so that a slow peer holds up nobody else ([5084ec4](https://github.com/abyss-hq/agent/commit/5084ec42f836770a8827872552be67b68f3742d8))


### Bug Fixes

* **mesh:** greet a peer again when two crossed greetings lost their answers ([6d5fdbf](https://github.com/abyss-hq/agent/commit/6d5fdbff24b5953d87dc1b90a2447d36d00e37e3))


### Performance Improvements

* **device:** equal datagrams cross the kernel together ([ce09943](https://github.com/abyss-hq/agent/commit/ce09943ffc18b5300a8d93f837ac79fdd5a2b9a8))
