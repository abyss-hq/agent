# Changelog

## [0.10.0](https://github.com/abyss-hq/agent/compare/v0.9.0...v0.10.0) (2027-01-02)


### Features

* **cli:** give an exposed program a certificate with --https ([e96a011](https://github.com/abyss-hq/agent/commit/e96a011264a526964dc5ceb6f7e7114e270f06ac))
* **cli:** open a local program to the Mesh with abyss expose ([46db0ac](https://github.com/abyss-hq/agent/commit/46db0ac2dd1eaf207cb85f4cfb534069efb0abcc))
* **mesh:** reach devices by their names ([4728ca0](https://github.com/abyss-hq/agent/commit/4728ca08eea1c6c67eca6c20140f78c5fa37c667))


### Bug Fixes

* **mesh:** confirm peer reachability while the network map is visible ([5edceb0](https://github.com/abyss-hq/agent/commit/5edceb0e54e59d82c4221acb7e7e9b8a878425b3))

## [0.9.0](https://github.com/abyss-hq/agent/compare/v0.8.0...v0.9.0) (2027-01-02)


### Features

* **cli:** name the functions Lighthouse, Transit node and domains ([5fe1b31](https://github.com/abyss-hq/agent/commit/5fe1b31ab4b6acbe04af14dbd2afe8fbb4e75135))

## [0.8.0](https://github.com/abyss-hq/agent/compare/v0.7.0...v0.8.0) (2027-01-02)


### Features

* **forwarder:** lead to several destinations on port 443 by server name ([b3e9e03](https://github.com/abyss-hq/agent/commit/b3e9e0375403c5f05af5d1a1e71697cd0c845821))

## [0.7.0](https://github.com/abyss-hq/agent/compare/v0.6.1...v0.7.0) (2027-01-02)


### Features

* **android:** embed the personal agent in abyss-jni ([16c3da2](https://github.com/abyss-hq/agent/commit/16c3da22fbef332a28b9e2408f055403332d40af))
* **mesh:** go through another VPN on Linux and Windows ([50b93ce](https://github.com/abyss-hq/agent/commit/50b93ce751aaafc2e95e9841426944e0269f5b56))
* **proxy:** serve XHTTP and gRPC on port 443 beside Vision ([f2d1183](https://github.com/abyss-hq/agent/commit/f2d1183eb0aae92c7386f2e89e7f8c6d9d261ffc))

## [0.6.1](https://github.com/abyss-hq/agent/compare/v0.6.0...v0.6.1) (2027-01-01)


### Bug Fixes

* **release:** build the agent for Windows with its generator complete ([b623606](https://github.com/abyss-hq/agent/commit/b623606b9f3654003e5433b24e01b617d008db6f))

## [0.6.0](https://github.com/abyss-hq/agent/compare/v0.5.0...v0.6.0) (2027-01-01)


### Features

* **cli:** upgrade the installed agent on Linux and macOS ([3624471](https://github.com/abyss-hq/agent/commit/3624471f01b1e2a6655c7e9a31d6578d42f38c7e))
* the agent on Windows ([1de6ae6](https://github.com/abyss-hq/agent/commit/1de6ae6f5dfa6e42b9fb86bd39fe01fcd9855b1b))


### Bug Fixes

* **exit:** recover from a lost network on Linux ([3f3827f](https://github.com/abyss-hq/agent/commit/3f3827f6a0e496a03ef3f2c52dffc272857096e4))
* **mesh:** keep the bursts of fast connections over long distances ([5c2a42f](https://github.com/abyss-hq/agent/commit/5c2a42ff5a46121f774e1c4f53ca7d13f01bfd6f))

## [0.5.0](https://github.com/abyss-hq/agent/compare/v0.4.0...v0.5.0) (2027-01-01)


### Features

* **ipc:** share the desktop agent socket with the macOS client ([264816c](https://github.com/abyss-hq/agent/commit/264816c5acaa9af4d101711a6dfa80af8aff140c))
* **mesh:** carry Direct and Relay traffic through an active VPN on macOS ([cb942f7](https://github.com/abyss-hq/agent/commit/cb942f743be6d9a73ed2d4178761fec1973adc27))
* **monitor:** tell the panel how busy a machine is ([#6](https://github.com/abyss-hq/agent/issues/6)) ([f765c79](https://github.com/abyss-hq/agent/commit/f765c79c1b181ada91f5f412674ff37ccb051cd9))


### Bug Fixes

* **cli:** use the desktop socket for unprivileged status on macOS ([d7c277c](https://github.com/abyss-hq/agent/commit/d7c277cd62117166c5c851301b77e5a7a74d884d))

## [0.4.0](https://github.com/abyss-hq/agent/compare/v0.3.0...v0.4.0) (2027-01-01)


### Features

* **agent:** enroll one device for Mesh and locally permitted server functions ([0d5ee73](https://github.com/abyss-hq/agent/commit/0d5ee736768d3975ef8c8bf8798422da631c1268))
* **install:** apply selected newer releases on managed Linux servers ([e89f88c](https://github.com/abyss-hq/agent/commit/e89f88cf57aebe703d83d55d949d82044cf4dde5))
* **mesh:** connect devices without a common Relay through the panel ([0d6ba61](https://github.com/abyss-hq/agent/commit/0d6ba61b859df366a2db877c470b13ee13137c40))


### Bug Fixes

* **install:** keep personal permissions clear on agent updates ([6364a3b](https://github.com/abyss-hq/agent/commit/6364a3b56438c9f940c2dcb19d0dc45c3d164179))
* **install:** replace the unit with the agent and take back a release that does not last ([73d41ff](https://github.com/abyss-hq/agent/commit/73d41ff21a0f41054e0910d1aa81c620b8a47286))

## [0.3.0](https://github.com/abyss-hq/agent/compare/v0.2.0...v0.3.0) (2026-12-31)


### Features

* **agent:** report graceful shutdown to the panel ([79407b0](https://github.com/abyss-hq/agent/commit/79407b0f08f6b3525b2da974c625af5d271220d4))
* **cli:** sand for the headings and for what a person picks ([ef4ddfd](https://github.com/abyss-hq/agent/commit/ef4ddfdffa1acff7d125563eea844ab57dfe6986))
* **cloudflare:** the Edge role as a Cloudflare Worker ([5969b08](https://github.com/abyss-hq/agent/commit/5969b08dfa792f5bb9f1e8bd11f7251519edb636))
* **cloudflare:** the Relay role on a Durable Object ([0686169](https://github.com/abyss-hq/agent/commit/06861690c4c406e1a9954f039a2ff2369e3160f8))
* **ipc:** share the local agent API with Linux Desktop ([e802d57](https://github.com/abyss-hq/agent/commit/e802d578ad7ff72882dd2ba3f0a49d3c998aab0b))
* **proxy:** the transport ws for an exit node behind an HTTPS server ([f50bd7d](https://github.com/abyss-hq/agent/commit/f50bd7d13276cd4eaa05d7bcd876696fbcd3b619))
* **relay:** a relay over WebSocket, for a host without an address of its own ([2c951f4](https://github.com/abyss-hq/agent/commit/2c951f4dd8a422555597a7dbed8d03a0874dcc27))
* **relay:** unify service status and recover across Mesh paths and entrances ([151d54f](https://github.com/abyss-hq/agent/commit/151d54f36706da4dc61ce0c2720a865e30381df1))


### Bug Fixes

* **ipc:** explain strict reverse path filtering when selecting an exit ([4719124](https://github.com/abyss-hq/agent/commit/47191242a21f3650920949b25a488c020c70d39d))


### Reverts

* feat(cli): sand for the headings and for what a person picks ([c4a0dce](https://github.com/abyss-hq/agent/commit/c4a0dcedf3543e9340a81facc0697447ca19fba8))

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
