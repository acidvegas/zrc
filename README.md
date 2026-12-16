<p align="center"><img src="docs/logo.svg" alt="Zero Relay Chat" width="760"></p>

> [!WARNING]
> **ZRC is entirely experimental.** The protocol, the firmware and this repo can change at any time, and the wire format is not stable. It has been tested on real hardware with only three nodes and a gateway. Every number about hundreds or thousands of users comes from a simulator, not from a real crowd. Do not rely on it for anything that matters.

Zero Relay Chat *(ZRC)* is IRC without the internet. Every user carries a small radio, every radio is also a relay, and together they form a self-healing mesh that carries channels, nicknames and encrypted private messages with no towers, no Wi-Fi, no servers and no accounts.

It runs on IEEE 802.15.4, the 2.4 GHz radio inside Zigbee and Thread. That radio is everywhere and almost nobody uses it for people. It moves sensor readings and light switch commands around a house. ZRC uses it for chat instead, and is built to hold up in the places where phones stop working: festivals, malls, campgrounds, stadiums, outages and protests, with hundreds to thousands of people in range of each other.

![How it fits together](docs/diagrams/overview.svg)

## Why 802.15.4

- **It's a real mesh radio.** 802.15.4 was designed for many small devices talking over short hops. The nRF52840 has it built in next to Bluetooth, for a few dollars a board.
- **It's low power.** A node listens all the time on a small LiPo.
- **It's quiet spectrum.** Most crowds jam Wi-Fi and cellular. The upper 802.15.4 channels sit beside them instead of on top of them *(ZRC uses channel 25, clear of US Wi-Fi and of Bluetooth advertising)*.
- **It's not Zigbee or Thread.** Those stacks are built for a home network of a few hundred devices, with coordinators, routers and joining. ZRC throws all of that away. There is no coordinator and no joining: a node turns on and is part of the mesh. Every node is equal, and every message is a flood that the mesh relays as far as it is allowed to go.

## What it does

- IRC semantics over the air: nicknames, channels, `PRIVMSG`, `NOTICE`, `JOIN`, `PART`, `TOPIC`. Two built-in channels, `#local` *(your area, 4 hops)* and `#wide` *(the whole mesh)*. Any other channel name works too.
- Every node has an Ed25519 identity. Chat lines are signed, and the receiver shows whether the signature checked out.
- Private messages are end-to-end encrypted *(X25519 + XChaCha20-Poly1305)* and only travel toward the person they are for.
- A gateway node on USB bridges the mesh to a web console and to a normal IRC server, so laptops can join with irssi, WeeChat or HexChat.
- Firmware updates spread over the mesh itself, node to node, with a canary first and automatic rollback.
- It scales with crowd density: nodes measure how many neighbours they hear and slow their beacons, back off their relays and turn their transmit power down so a packed room stays usable.

![Web console showing a conversation over the mesh](docs/web-ui.png)

## Hardware

### Parts list

This is what the test mesh is built from: three nodes and one gateway.

| Part | Role | Where |
| --- | --- | --- |
| Pro Micro nRF52840 *(nice!nano clone, Teyleten, 3-pack)* | Node | [Amazon](https://www.amazon.com/dp/B0CYLNZ6V4) |
| 0.96in SSD1306 OLED, 128x64, I2C | Node screen | [Amazon](https://www.amazon.com/dp/B0G9HKMLN9) or [Amazon](https://www.amazon.com/dp/B0F6SGQ9LZ) |
| 6x6mm tactile push button | Node input | [Amazon](https://www.amazon.com/dp/B07X8T9D2Q) |
| 3.7V LiPo, 250 mAh *(small)* | Node power | [Amazon](https://www.amazon.com/dp/B08FD3V6TF) |
| 3.7V LiPo, 2000 mAh *(long life)* | Node power | [Amazon](https://www.amazon.com/dp/B0FPCWFFYB) |
| Seeed XIAO nRF52840 *(or Sense)* | Gateway | [Seeed Studio](https://www.seeedstudio.com/Seeed-XIAO-BLE-Sense-nRF52840-p-5253.html) |

Any SSD1306 at I2C address 0x3C, any momentary button and any single-cell LiPo will do. The battery solders to the Pro Micro's `B+` and `B-` pads, so the plug type doesn't matter.

### Better radios

The Pro Micro and the XIAO nRF52840 both use a small chip or PCB antenna with no connector for an external one. Range is the biggest limit on a mesh like this: every extra metre a node reaches is fewer hops for every message. A board with a real external antenna is the obvious upgrade.

[Seeed's XIAO nRF54L15](https://www.seeedstudio.com/XIAO-nRF54L15-p-6493.html) *(about $10, also as a [Sense](https://www.seeedstudio.com/XIAO-nRF54L15-Sense-p-6494.html) version)* is the best fit we know of:

- Its radio does 802.15.4, the same as the nRF52840.
- It has an onboard ceramic antenna **and** an external antenna connector, with an RF switch between them.
- It is the size of the XIAO gateway, with a LiPo charger built in.

Things to know before buying:

- The connector is **IPEX4** *(also sold as MHF4)*, smaller than U.FL. A standard U.FL antenna won't fit; get an IPEX4 2.4 GHz antenna or an IPEX4 to U.FL pigtail.
- The RF switch is controlled by firmware, and needs power even to use the onboard antenna.
- **ZRC does not run on it yet.** It is a different chip *(nRF54L15, not nRF52840)*, so the firmware needs a board port. It has not been built or tested on it.

### Node wiring

![Node wiring](docs/diagrams/wiring.svg)

| Pro Micro pin | Goes to                     |
|---------------|-----------------------------|
| `017`         | OLED SDA                    |
| `020`         | OLED SCL                    |
| `VCC`         | OLED VCC                    |
| `GND`         | OLED GND                    |
| `022`         | Button *(other leg to GND)* |
| `B+` / `B-`   | LiPo                        |

The OLED is powered from the switched `VCC` pin, which the firmware turns on at boot. The battery is read through VDDH, so no divider is needed.

The gateway needs no wiring, just USB.

## How it works

### Radio layer

![A ZRC frame on the air](docs/diagrams/packet.svg)

ZRC runs on 802.15.4 at 250 kbps, channel 25, PAN `0xb4c0`, using Zephyr's 6LoWPAN stack. Every ZRC frame is a UDP datagram to the link-local all-nodes address `ff02::1` on port 6667, so every node in range hears every transmission. There are no unicast links and no routing tables. A radio packet holds about 100 bytes of UDP payload, and ZRC's formats are built to fit the common case in one packet.

### Frame header

Every frame starts with a 16-byte header:

| Field    | Size | Meaning                          |
|----------|------|----------------------------------|
| `magic`  | 2    | `ZR`                             |
| `proto`  | 1    | Protocol version *(currently 7)* |
| `type`   | 1    | Frame type, below                |
| `ttl`    | 1    | Hops left                        |
| `hops`   | 1    | Hops taken                       |
| `seq`    | 2    | Per-origin sequence number       |
| `origin` | 8    | Node id of the sender            |

`(origin, seq)` identifies a frame across the whole mesh. Every node keeps a cache of the last 96 it has seen and drops repeats.

### Frame types

| Type | Name                  | Hops    | Purpose                                                                                        |
|------|-----------------------|---------|------------------------------------------------------------------------------------------------|
| 1    | `HELLO`               | 1       | Neighbour beacon: running version, firmware offer, battery, reset reason, nick, transmit power |
| 3, 4 | `PING`, `PONG`        | 15      | Reachability and round-trip time                                                               |
| 5, 6 | `OTA_REQ`, `OTA_DATA` | 1       | Firmware transfer between neighbours                                                           |
| 7    | `IRC`                 | 4 or 15 | A chat line *(packed, see below)*                                                              |
| 8    | `ADMIN`               | 15      | Operator command signed with the admin key                                                     |
| 9    | `STAT`                | 15      | Counters sent back to the operator                                                             |
| 10   | `OTA_CTL`             | 15      | Staged rollout state                                                                           |
| 11   | `PRES`                | 4 or 15 | Presence: nick, public key, joined channels, signed                                            |
| 12   | `DM`                  | 15      | Encrypted private message, routed toward its receiver                                          |
| 13   | `SIG`                 | 4 or 15 | Signature of the chat line one sequence number earlier                                         |
| 14   | `KEYREQ`              | 15      | "Whoever has this nick, announce yourself"                                                     |

The header layout, the `ZR` magic, the start of `HELLO` and the three OTA frames never change. Nodes on different protocol versions can always update each other.

### Identity

At first boot a node makes an Ed25519 key pair. Its 8-byte node id is the first 8 bytes of `BLAKE2b(public key)`, with the locally-administered bit set. The id is also the node's 802.15.4 extended address, so the previous hop of every frame is known for free. A node starts with a name from a built-in list of 256, picked by its id *(lark, luke, lionel...)*, and can be renamed. On IRC a mesh user shows up as `nick!nodeid@zerorelaychat`.

### Flooding with suppression

![Flooding with counter suppression](docs/diagrams/flood.svg)

Anything addressed to a channel or to everyone is flooded:

1. A node that hears a new frame with hops left queues it for relay after a random wait *(0 to 300 ms)*.
2. While waiting it counts how many other nodes it hears relaying the same frame.
3. If it heard 3 copies before its timer fires, it skips its own relay. Its neighbours already have it.

This is counter-based suppression. In a dense area most nodes stay quiet and only a few relay, while along a thin chain every node relays. Wide frames *(more than 4 hops)* are also rate limited per origin at every relay, a burst of 6 then one every 5 s, so one node cannot flood the mesh.

`#local` lines go 4 hops. `#wide` lines and everything else go 15. After a node has been up for 35 minutes and has heard a full round of presence, it also stops relaying lines for channels that no node it knows about has joined *(the joined channels travel in presence as a 64-bit bloom filter)*.

### Chat lines

![Chat lines and signatures](docs/diagrams/chatline.svg)

A chat line goes out as two frames: the line in an `IRC` frame, then its 64-byte Ed25519 signature in a `SIG` frame with the next sequence number. Splitting them keeps most lines inside a single radio packet. A line split into fragments is lost if any fragment is, and that loss compounds at every hop.

Lines are packed before they go on air:

| On air                 | Means                              |
|------------------------|------------------------------------|
| `\x03nick text`        | `:nick PRIVMSG #local :text`       |
| `\x04nick text`        | `:nick PRIVMSG #wide :text`        |
| `\x01nick target text` | `:nick PRIVMSG target :text`       |
| `\x02nick target text` | `:nick NOTICE target :text`        |
| `:...`                 | Anything else, as the raw IRC line |

`:lark PRIVMSG #local :hello there` is 33 bytes as IRC and 17 bytes on air.

A receiver holds a line for up to 1.5 s waiting for its signature, then shows it marked verified, or unverified if the signature never came. A relay passes a signature on only behind a line it relayed itself. If the signature overtakes its line, the relay holds it and sends it right after the line. A bad signature never hides a line; it is only counted.

### Presence

Every 5 minutes *(plus up to a minute of jitter)* a node sends a signed `PRES` frame with its nick, version, battery, public key and joined channels. Presence normally stays within 4 hops. Every sixth one, and the ones after boot, a join or a nick change, go mesh-wide. This is how nodes learn each other's keys and how the IRC bridge builds its user lists. Nodes forget a peer they have not heard from in 35 minutes.

### Private messages

![DM routing](docs/diagrams/dm.svg)

A `DM` frame carries the receiver's id, a distance field, a flags byte, an 8-byte random nonce, then the packed line encrypted with XChaCha20-Poly1305 *(the nonce zero-padded to 24 bytes, the sender and receiver ids as associated data)*. The key is `BLAKE2b(X25519(my secret, their public key))`, both converted from the Ed25519 keys.

- **Routing.** Every node knows roughly how many hops away each peer is, from the floods it has heard. A relay passes a DM on only if it is no farther from the receiver than the node it got the DM from, then rewrites the distance with its own. The DM flows downhill toward its receiver instead of across the whole mesh.
- **Keys.** The sender's 32-byte public key rides along on the first DM to each peer, and again after that peer reboots. After that it is left out, so a short DM fits one packet.
- **Unknown keys.** If you DM a nick whose key you don't have yet, the DM is held, a `KEYREQ` goes out, and the DM is sent encrypted once that node announces itself. After 15 s without a key it fails with an error. A DM is never sent in the clear.

### Crowd scaling

![Crowd power control](docs/diagrams/crowd.svg)

In a crowd every node hears every other, and one 250 kbps channel is shared by all of them. So each node estimates how many different neighbours it hears directly over the last 30 to 60 seconds *(linear counting on a 256-bit map)* and adapts:

- **Beacons and relay waits** stretch from 1x to 8x as the count goes from 12 to 96.
- **Relays** skip after 2 copies instead of 3 from 48 neighbours up.
- **Transmit power** steps down 4 dB while the node hears more than 32 neighbours, and back up below 12, between -20 and +8 dBm. A node never runs more than one step below the loudest neighbour it hears *(the `HELLO` carries each node's power)*. That keeps links two-way, which DM routing depends on.

Turning power down splits a packed room into many small neighbourhoods that each carry their own traffic, so the airtime is reused across the room instead of shared by everyone in it.

### Channels

Nodes start on channel 25. The operator can move the whole mesh with one signed `chan` command. Every node waits 15 s before switching so the command spreads first. A node that hears nothing for a minute assumes it missed something and hunts: it listens on its own channel, 26 and 25 in turn and stays wherever it hears the mesh. The `scan` command measures how busy all 16 channels are from every node.

### Firmware updates over the mesh

![Updates over the mesh](docs/diagrams/ota.svg)

Updates spread node to node, Deluge style:

1. The gateway receives a signed node image over USB and starts offering it in its `HELLO`.
2. A node that hears of a newer image erases its spare slot and asks a neighbour for a window of 32 chunks of 64 bytes. Its request carries a bitmap of what it is still missing.
3. Chunks are broadcast, so every node working on the same window picks them up at once. Nodes that finish start offering the image themselves.
4. When the image is complete and its CRC matches, the node asks MCUboot for a test swap and reboots. MCUboot checks the ECDSA P-256 signature.
5. The new image confirms itself only after running 60 s with a working radio and a neighbour heard. Otherwise MCUboot rolls back.

Rollouts are staged. The gateway names one canary node, and only that node takes the image. Once it has run healthily for 90 s the gateway releases it to everyone. A mesh with no gateway still updates after a 5 minute grace period. Updating three nodes takes about 7 to 8 minutes.

### Fault tolerance

- A hardware watchdog *(10 s)* is fed only while the radio thread is alive.
- If a node heard frames earlier but nothing for 3 minutes, it decides its radio is stuck and reboots.
- A crash record kept in reserved RAM survives the reboot and is saved to flash, so `stat` shows why a node last went down.
- Three failed boots in a row put a node in safe mode: it only takes updates and admin commands.
- Hardware stack protection is on.

## Scale

Simulated with `sim/scale.py`, a discrete-event model of the firmware. It models real airtime, CSMA, lossy links, interference from frames too weak to decode, capture *(a receiver keeps the stronger of two overlapping frames when it is 3 dB louder)*, one-way links and the power steps. Numbers are delivery of `#local` / `#wide` / DMs.

**Everyone in one room** *(everyone hears everyone at full power)*:

| People | Chat every 2 min | Chat every 30 s              |
|--------|------------------|------------------------------|
| 50     | 100 / 100 / 100  | 100 / 100 / 100              |
| 100    | 97 / 100 / 100   | 96 / 99 / 100                |
| 200    | 94 / 100 / 100   | 87 / 96 / 100                |
| 400    | 94 / 98 / 98     | 92 / 95 / 100 *(every 60 s)* |
| 800    | 92 / 93 / 99     |                              |
| 2000   | 89 / 90 / 99     |                              |

Without power control the same 2000-person room gets 30% on `#local`.

**Spread-out venue** *(each person hears about 12 others)*:

| People | Chat every 2 min | Chat every 30 s |
|--------|------------------|-----------------|
| 300    | 97 / 99 / 100    | 91 / 91 / 96    |
| 1000   | 92 / 99 / 96     | 80 / 88 / 91    |
| 3000   | 92 / 97 / 98     | 77 / 88 / 89    |

The limit is not how many people there are but how many messages per second an area carries. 1000 people each sending a line every 30 s is about 33 messages a second.

These numbers come from the simulator. The firmware has been tested on real hardware with three nodes and a gateway, not with hundreds, so treat them as a design target, not a result.

## Building

You need [Zephyr 4.5](https://docs.zephyrproject.org/latest/develop/getting_started/index.html) *(main branch)* with the Zephyr SDK, `west`, and the Python packages `cryptography` and `pyserial`.

### Keys

ZRC uses two keys. Neither leaves your machine.

- **Image signing key** *(ECDSA P-256)*: MCUboot on every node only boots images signed with it.
- **Admin key** *(Ed25519)*: nodes only obey remote admin commands signed with it. Its public half is compiled into the firmware.

```
mkdir -p keys
python3 ~/zephyrproject/bootloader/mcuboot/scripts/imgtool.py keygen -k keys/zrc-test-ec-p256.pem -t ecdsa-p256
openssl genpkey -algorithm ed25519 -out keys/zrc-test-admin-ed25519.pem
```

`build.sh` reads these paths by default. Set `ZRC_SIGNING_KEY` and `ZRC_ADMIN_KEY` to use others. The web app signs admin commands with `keys/zrc-test-admin-ed25519.pem`.

### Build

```
source ~/zephyrproject/.venv/bin/activate
source ~/zephyrproject/zephyr/zephyr-env.sh
./firmware/build.sh
```

This builds everything into `dist/`:

| File                    | What it is                                                               |
|-------------------------|--------------------------------------------------------------------------|
| `zrc-node-promicro.uf2` | MCUboot plus the signed node app, for the first USB flash of a Pro Micro |
| `zrc-node-ota.bin`      | The signed node app, pushed over the mesh                                |
| `zrc-gateway-xiao.uf2`  | The gateway firmware                                                     |

Bump `PATCHLEVEL` in `firmware/VERSION` before building an update. Nodes only take a newer version.

## Flashing

### Nodes *(once, over USB)*

1. Plug the Pro Micro into USB and double-tap reset *(short `RST` to `GND` twice)*. Its UF2 bootloader shows up as a USB drive.
2. Copy `dist/zrc-node-promicro.uf2` onto it. The board reboots into ZRC.

From then on, nodes are updated over the mesh.

### Gateway

1. Plug the XIAO into USB and double-tap its reset button. A USB drive whose name starts with `XIAO` appears.
2. Copy `dist/zrc-gateway-xiao.uf2` onto it.

To update a running gateway without touching it, send `dfu` on its serial console. It reboots into the bootloader drive, and you copy the new UF2 onto it.

## Running

Start the gateway app on the computer the XIAO is plugged into:

```
python3 gateway/app.py
```

| Option | Default          | Meaning                  |
|--------|------------------|--------------------------|
| `-d`   | first XIAO found | Gateway serial device    |
| `-H`   | `0.0.0.0`        | Web console bind address |
| `-p`   | `8080`           | Web console port         |
| `-i`   | `6667`           | IRC server port          |

- **Web console** at `http://<host>:8080`: chat tabs for every channel and DM, the nodes in range, node stats, and a test bench for pings, relay tuning and firmware pushes.
- **IRC** at `<host>:6667` with any client. Mesh users show up in channel lists. DMs to them are encrypted on the mesh.
- **Firmware updates:** push node firmware from the web console *(or `POST /ota` with the image)*. The app runs the canary rollout and releases it once the canary is healthy.

### On a node

The OLED shows chat, the neighbour list and status pages. Tap the button for the next page, double tap to send a message, hold to ping everyone. The screen turns off after 30 s and wakes on any press or incoming message.

### Commands

Admin commands go to one node or every node, signed by the web app. Any node also takes them on its own USB console as `do <cmd>`.

| Command                         | Effect                                                    |
|---------------------------------|-----------------------------------------------------------|
| `stat`                          | Every node reports its counters, in four one-packet parts |
| `scan`                          | Measure how busy each radio channel is                    |
| `chan <11-26>`                  | Move to another channel after 15 s                        |
| `txpwr <dBm>`                   | Set the maximum transmit power                            |
| `relayk <n>` / `relaywait <ms>` | Relay suppression tuning                                  |
| `nick <name>` / `chans <#a,#b>` | Rename, set joined channels                               |
| `irc <line>`                    | Send an IRC line from that node                           |
| `rejoin`                        | Announce presence mesh-wide and rejoin channels           |
| `reboot` / `safe off`           | Restart, leave safe mode                                  |

The USB console also takes `msg`, `irc`, `ping`, `info`, `bench`, `reboot`, `dfu` and, on the gateway, the `ota_*` commands the web app uses. See the top of `firmware/src/main.c`.

## Testing

```
make -C firmware/tests          # unit tests under AddressSanitizer and UBSan
make -C firmware/tests fuzz     # libFuzzer on the frame parsers, 60 s
python3 sim/scale.py -n 1000 -k 3 --adapt --power
```

The protocol core *(`firmware/src/core`)* is plain C with no Zephyr dependency, so the same code that runs on the radio is tested and fuzzed on a PC.

## Layout

```
zrc/
├── firmware/                  node and gateway firmware (Zephyr)
│   ├── src/
│   │   ├── main.c             main loop and USB console
│   │   ├── mesh.c             radio, relaying, chat, DMs, presence, crowd scaling, channels
│   │   ├── ota.c              mesh firmware updates and staged rollout
│   │   ├── sys.c              identity, settings, battery, watchdog, crash records, safe mode
│   │   ├── ui.c               OLED and button
│   │   └── core/              wire formats and protocol logic, plain C, host-testable
│   ├── boards/                board overlays and flash partitions
│   ├── sysbuild/              MCUboot configuration
│   ├── lib/monocypher/        Ed25519, X25519, XChaCha20-Poly1305, BLAKE2b
│   ├── tests/                 unit tests and libFuzzer target for the core
│   ├── build.sh               builds every image into dist/
│   └── VERSION
├── gateway/                   runs next to the gateway node
│   ├── app.py                 web console, admin signing, OTA pushes and rollouts
│   ├── irc.py                 IRC server bridged to the mesh
│   └── index.html             the web console
├── sim/                       mesh simulators
│   ├── scale.py               full traffic model of the firmware
│   ├── sim.py                 relay tuning model (single floods)
│   └── results/               current results, older runs in results/old/
└── docs/                      logo, icon, diagrams, screenshots
```

`keys/` *(your signing keys)* and `dist/` *(build output)* are created locally and never committed.

## Status

Working on real hardware: chat, signatures, encrypted DMs, presence, the IRC bridge, crowd scaling, channel moves and hunting, and over-the-air updates across protocol changes, with no USB after the first flash.

Not done yet:

- **Typing on a node.** You can read on the OLED and send canned messages, but composing needs the gateway. A phone app talking to its node over Bluetooth is the next big piece.
- **Field testing.** Everything beyond four boards is simulated. The next step is 10 to 20 nodes spread through a building.
- **Battery life** has not been measured.
