# ufw-docker-automated

Manage Docker containers firewall with UFW!

If you use Docker, you may know docker's publish port function (`docker -p 8080:80` ) directly talks to **iptables** and update rules accordingly.
This conflicts with Ubuntu/Debian's `ufw` firewall manager and bypasses ufw rules.

Lot of [issues](https://github.com/moby/moby/issues/4737) were raised, but Docker didn't "fix" the issue.
Fortunately some smart people found the solution to this problem and my favorite one is [ufw-docker](https://github.com/chaifeng/ufw-docker). You can read more about it on the project's readme.

Original **ufw-docker** project is very easy to use, but it's static, doesn't track container IP changes. If original container's IP changes somehow _(e.g server reboot)_, your rule will be invalid.
This project solves that problem by listening to the Docker API events.

## Features

- Automate ufw-docker rules
- Automate docker container's firewall with labels
- Single binary, with UFW and Docker installed on the host
- Supports docker-compose
- Supports both inbound/outbound rules
- Reloads current Compose firewall labels without recreating containers
- Repairs missing and stale rules after restarts, network changes, and missed events
- Previews reloads with a dry run

## Supported labels

| Label key      | Value / Syntax                                                   | Example                                                     |
| -------------- | ---------------------------------------------------------------- | ----------------------------------------------------------- |
| UFW_MANAGED    | TRUE _(Required for all rules)_                                  | `-l UFW_MANAGED=TRUE`                                       |
| UFW_ALLOW_FROM | CIDR/IP-SpecificPort-Comment , Semicolon separated, default=any  | `-l UFW_ALLOW_FROM=192.168.3.0/24-LAN;10.10.0.50/32-53-DNS;fe80::/64-IPv6Subnet` |
| UFW_DENY_OUT   | TRUE _(Required if outbound rules are defined)_                  | `-l UFW_DENY_OUT=TRUE`                                      |
| UFW_ALLOW_TO   | CIDR/IP-SpecificPort-Comment , Semicolon separated, default=none | `-l UFW_ALLOW_TO=192.168.3.0/24-LAN;10.10.0.50/32-53-DNS;fe80::1-IPv6Dns`   |

## Example

```yml
# To use with docker-compose add labels: section to your docker-compose.yml file
version: '2.1'
services:
  nginx:
    image: nginx:alpine
    ports:
      - '8080:80'
      - '8081:81'
    labels:
      UFW_MANAGED: 'TRUE'
      UFW_ALLOW_FROM: '172.10.50.32;192.168.3.0/24;10.10.0.50/32-80-LAN;fe80::/64-IPv6Subnet'
      UFW_DENY_OUT: 'TRUE'
      UFW_ALLOW_TO: '8.8.8.8-53-GoogleDNS;1.1.1.0/24-53-CloudflareDNS;192.168.10.24-8080-LAN;2606:4700:4700::1111-CloudflareDNS;2001:4860:4860::8888-GoogleDNS;fe80::/64-IPv6Subnet'
    networks:
      - my-network

networks:
  my-network:
    driver: bridge
```

```sh
# Allow from any
➜ docker run -d -p 8080:80 -p 8081:81 -l UFW_MANAGED=TRUE nginx:alpine

# Allow from any + deny all out
➜ docker run -d -p 8082:82 -p 8083:83 -l UFW_MANAGED=TRUE -l UFW_DENY_OUT=TRUE nginx:alpine

# Allow from certain IP address
➜ docker run -d -p 8084:84 -p 8085:85 -l UFW_MANAGED=TRUE -l UFW_ALLOW_FROM=192.168.3.0 nginx:alpine

# Allow from certain CIDR ranges
➜ docker run -d -p 8086:86 -p 8087:87 -l UFW_MANAGED=TRUE -l UFW_ALLOW_FROM="192.168.3.0/24;10.10.0.50/32" nginx:alpine

# Allow from certain IP address, CIDR ranges + comments
➜ docker run -d -p 8088:88 -p 8089:89 -l UFW_MANAGED=TRUE -l UFW_ALLOW_FROM="172.10.5.0;192.168.3.0/24-LAN;10.10.0.50/32-DNS" nginx:alpine

# Allow from certain IP address, CIDR ranges + deny all out + allow to some IP range (specific port defined) + comments
➜ docker run -d -p 8090:90 -p 8091:91 -l UFW_MANAGED=TRUE -l UFW_ALLOW_FROM="172.10.5.0;192.168.3.0/24-LAN;10.10.0.50/32-DNS" -l UFW_DENY_OUT=TRUE -l UFW_ALLOW_TO="8.8.8.8-53-GoogleDNS;1.1.1.0/24-53-CloudflareDNS;192.168.10.0/24-LAN" nginx:alpine

# Allow from certain IP address, CIDR ranges to different Port + comments
➜ docker run -d -p 8092:88 -p 8093:89 -p 8094:90 -l UFW_MANAGED=TRUE -l UFW_ALLOW_FROM="0.0.0.0/0-88-Internet;192.168.3.0/24-89-LAN;10.10.0.50-90" nginx:alpine

# Results
➜ sudo ufw status
Status: active

To                         Action      From
--                         ------      ----
22                         ALLOW       Anywhere

172.17.0.2 80/tcp          ALLOW FWD   Anywhere                   # pensive_davinci:bb01e89284b6
172.17.0.2 81/tcp          ALLOW FWD   Anywhere                   # pensive_davinci:bb01e89284b6
172.17.0.3 83/tcp          ALLOW FWD   Anywhere                   # vigorous_wescoff:97403d2d7e08
172.17.0.3 82/tcp          ALLOW FWD   Anywhere                   # vigorous_wescoff:97403d2d7e08
Anywhere                   DENY FWD    172.17.0.3                 # vigorous_wescoff:97403d2d7e08
172.17.0.4 84/tcp          ALLOW FWD   192.168.3.0                # sweet_poitras:b7f4cbdd363b
172.17.0.4 85/tcp          ALLOW FWD   192.168.3.0                # sweet_poitras:b7f4cbdd363b
172.17.0.5 87/tcp          ALLOW FWD   192.168.3.0/24             # objective_moore:473a2fd127c4
172.17.0.5 87/tcp          ALLOW FWD   10.10.0.50                 # objective_moore:473a2fd127c4
172.17.0.5 86/tcp          ALLOW FWD   192.168.3.0/24             # objective_moore:473a2fd127c4
172.17.0.5 86/tcp          ALLOW FWD   10.10.0.50                 # objective_moore:473a2fd127c4
172.17.0.6 89/tcp          ALLOW FWD   172.10.5.0                 # goofy_dijkstra:3c4d49d8e118
172.17.0.6 89/tcp          ALLOW FWD   192.168.3.0/24             # goofy_dijkstra:3c4d49d8e118 LAN
172.17.0.6 89/tcp          ALLOW FWD   10.10.0.50                 # goofy_dijkstra:3c4d49d8e118 DNS
172.17.0.6 88/tcp          ALLOW FWD   172.10.5.0                 # goofy_dijkstra:3c4d49d8e118
172.17.0.6 88/tcp          ALLOW FWD   192.168.3.0/24             # goofy_dijkstra:3c4d49d8e118 LAN
172.17.0.6 88/tcp          ALLOW FWD   10.10.0.50                 # goofy_dijkstra:3c4d49d8e118 DNS
172.17.0.7 90/tcp          ALLOW FWD   172.10.5.0                 # wonderful_wilson:447017665de8
172.17.0.7 90/tcp          ALLOW FWD   192.168.3.0/24             # wonderful_wilson:447017665de8 LAN
172.17.0.7 90/tcp          ALLOW FWD   10.10.0.50                 # wonderful_wilson:447017665de8 DNS
172.17.0.7 91/tcp          ALLOW FWD   172.10.5.0                 # wonderful_wilson:447017665de8
172.17.0.7 91/tcp          ALLOW FWD   192.168.3.0/24             # wonderful_wilson:447017665de8 LAN
172.17.0.7 91/tcp          ALLOW FWD   10.10.0.50                 # wonderful_wilson:447017665de8 DNS
8.8.8.8 53                 ALLOW FWD   172.17.0.7                 # wonderful_wilson:447017665de8 GoogleDNS
1.1.1.0/24 53              ALLOW FWD   172.17.0.7                 # wonderful_wilson:447017665de8 CloudflareDNS
192.168.10.0/24            ALLOW FWD   172.17.0.7                 # wonderful_wilson:447017665de8 LAN
Anywhere                   DENY FWD    172.17.0.7                 # wonderful_wilson:447017665de8
172.17.0.8 88/tcp          ALLOW FWD   Anywhere                   # stoic_roentgen:e34a3201c01b Internet
172.17.0.8 89/tcp          ALLOW FWD   192.168.3.0/24             # stoic_roentgen:e34a3201c01b LAN
172.17.0.8 90/tcp          ALLOW FWD   10.10.0.50                 # stoic_roentgen:e34a3201c01b
```

Once containers are stopped their ufw entries will be deleted.

## Reload and dry run

```sh
# Inspect the proposed changes without changing firewall rules.
sudo ufw-docker-automated reload --dry-run

# Add missing rules, remove stale managed rules, and repair rule ordering.
sudo ufw-docker-automated reload

# The packaged systemd service supports the same reload.
sudo systemctl reload ufw-docker-automated
```

Each pass inspects **all running containers**, reads their current addresses and
published ports, and compares the desired policy with `ufw show added`. Unrelated
manual UFW rules are preserved. New rules use an
`ufw-docker-automated:<container ID>` comment; legacy rules with the exact
`container-name:<12 hexadecimal characters>` comment format are also managed.
Do not use these reserved comment formats for manual rules.

For Compose containers, the program reads `com.docker.compose.project`,
`com.docker.compose.service`, `com.docker.compose.project.working_dir`,
`com.docker.compose.project.config_files`, and optional
`com.docker.compose.project.environment_file` metadata. It runs
`docker compose config --format json` with the recorded project files, working
directory, and environment files. This supports overrides, interpolation,
profiles, and both forms of Compose labels. Install the **Docker Compose v2
plugin** and keep these files accessible on the host running this program.
The rendered configuration is validated before any firewall changes. JSON and
rendered YAML are accepted because Compose v2.25.0 returns YAML despite the JSON
option ([upstream issue](https://github.com/docker/compose/issues/11627)). Invalid
or incomplete output still aborts reconciliation; parser diagnostics do not print
configuration contents, which can include secrets.

The four supported UFW labels come from the current service definition. Adding,
changing, or removing those labels takes effect on reload, without recreating the
container. IP addresses and port mappings still come from the running container;
editing Compose `ports` or `networks` requires recreating the container normally.
An inbound label's optional port is the **container port**, not its mapped host
port. Both `IP-comment` and `IP-port-comment` are supported, including hyphens in
comments. Explicit port labels only allow currently published matching ports.
Ports published exclusively on a loopback host address do not create routed
inbound allows. IPv4 and IPv6 rules use only nonempty matching container addresses.

Missing Compose files or services, unresolved environment variables, invalid
labels, and incomplete Docker discovery abort the pass before firewall changes.
Original shell environment values are not recoverable from Docker metadata;
keep interpolation values in the recorded environment files or the project's
`.env`. For hosts where the Compose sources are intentionally unavailable, use
`--compose=false` to use the labels stored on the containers instead. Use the
same setting for the daemon and manual reloads so they apply the same policy.
Containers without Compose metadata always use their stored labels.

Running the binary with no command (or with `run`) watches Docker lifecycle and
network events. Every event triggers a fresh state comparison, so a delayed
`die` event cannot delete rules merely because an earlier incarnation stopped.
Startup, event reconnection, and a periodic pass also repair missing rules. The
default interval is 30 seconds; change it with `run --interval=10s`. There is no
in-memory rule cache that can hide a failed firewall command.

The daemon and reload commands serialize discovery and changes with
`/run/lock/ufw-docker-automated.lock`. `--lock-file` changes that location; all
instances managing the same firewall must use the same path. `--timeout=2m`
limits an entire pass, including lock acquisition. Dry-run reads Docker, Compose,
and UFW and takes the same lock, but never applies firewall commands. It exits
after one preview, including when invoked as just `--dry-run`.

UFW applies commands individually, not as an atomic transaction. Failed commands
are reported and the next pass retries from actual firewall state. A recovered
outbound exception is added before repositioning its managed deny rule; an
unsuccessful deny reposition attempts restoration. Review the dry-run output
before changing production policy. A repair that would move a deny past an
overlapping manual routed allow is rejected before changes; resolve that manual
ordering explicitly. Managed allows take precedence over overlapping managed
denies, so policies on communicating containers should be consistent.

## Debian package

Build a local package with Go 1.24.10 (or its automatic toolchain download),
`make`, and `dpkg-deb`:

```sh
make deb VERSION=0.12.0~dev.2
sudo apt install ./dist/ufw-docker-automated_0.12.0~dev.2_amd64.deb
```

The package installs `/usr/bin/ufw-docker-automated`, a manual page, and a systemd
unit. Installation does not enable UFW, change its base configuration, or start
an inactive service automatically. During installation and upgrade it runs a read-only
prerequisite check: UFW must be active; `after.rules` must contain committed
Docker-to-UFW forwarding and deny rules; and the corresponding hooks and deny
paths must be loaded. When UFW has `IPV6=yes`, it also checks `after6.rules` and
IPv6 forwarding. Missing tools, inaccessible files, and unavailable kernel
firewall state are reported as unverified prerequisites.

Problems produce visible installation warnings and skip automatic service
restart. Package installation still completes so the host can be configured,
including when installing into an image or chroot. The check does not insert
rules, enable UFW, or start Docker. It checks the expected iptables integration;
custom subnet coverage and Docker's native nftables backend require separate
review. Rerun it after configuring the host:

```sh
sudo ufw-docker-automated check
```

Installation also migrates a manual installation using
`/etc/systemd/system/ufw-docker-automated.service` and
`/usr/local/bin/ufw-docker-automated`:

- It backs up the legacy full unit and its service-specific drop-ins, then
  replaces the full unit with a link to the packaged unit in
  `/usr/lib/systemd/system`. Existing enablement links keep working.
- It backs up and removes the old `/usr/local/bin` executable or symlink, so
  both the service and ordinary CLI commands use the packaged executable in
  `/usr/bin`. A symlink's target is left intact.
- The packaged service runs as root. An already active service is restarted
  after the prerequisite check and systemd reload succeed, including the first
  package installation over a manual installation. Inactive services remain
  stopped, and service masks are preserved.

Recovery backups are kept under
`/var/lib/ufw-docker-automated/legacy-systemd/migration.*`, including after package
removal. Review any old environment settings before restoring them as new
drop-ins; ordinary overrides of the packaged service survive subsequent upgrades.
Orphaned drop-ins with execution directives pointing to the old `/usr/local/bin`
binary are also archived and removed.
If the check fails, the old running process continues until you fix the reported
problems and explicitly restart the service. Manually launched processes outside
this systemd service must be stopped separately.
If systemd cannot reload its unit files, binary cleanup is deferred so its cached
legacy service can still run, and package configuration reports failure. Fix the reload error and rerun
`sudo dpkg --configure ufw-docker-automated` to finish cleanup.

Complete the UFW/Docker configuration below, then:

```sh
sudo ufw-docker-automated check
sudo ufw-docker-automated reload --dry-run
sudo systemctl enable --now ufw-docker-automated
sudo journalctl -u ufw-docker-automated -f
```

For a daemon using stored container labels, set both commands in a systemd
override (`sudo systemctl edit ufw-docker-automated`):

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/ufw-docker-automated run --compose=false
ExecReload=
ExecReload=/usr/bin/ufw-docker-automated reload --compose=false
```

Then run `sudo systemctl daemon-reload` and restart the service. Use
`reload --compose=false` for manual reloads too. See `--help` or
`man ufw-docker-automated` for options. To package a prebuilt Linux executable,
use `scripts/build-deb.sh --binary PATH --version VERSION --arch amd64`.

## Installation

**Step 1**. Install [_ufw-docker_](https://github.com/chaifeng/ufw-docker/pull/92)'s firewall rules on your ufw configuration file.

Open up `/etc/ufw/after.rules` file and add following code to the bottom of the file.

```conf
# BEGIN UFW AND DOCKER
*filter
:ufw-user-forward - [0:0]
:ufw-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -j ufw-user-forward

-A DOCKER-USER -j RETURN -s 10.0.0.0/8
-A DOCKER-USER -j RETURN -s 172.16.0.0/12
-A DOCKER-USER -j RETURN -s 192.168.0.0/16

-A DOCKER-USER -p udp -m udp --sport 53 --dport 1024:65535 -j RETURN

-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 172.16.0.0/12
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 192.168.0.0/16
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p udp -m udp --dport 0:32767 -d 172.16.0.0/12

-A DOCKER-USER -j RETURN

-A ufw-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW DOCKER BLOCK] "
-A ufw-docker-logging-deny -j DROP

COMMIT
# END UFW AND DOCKER

```

**Step 2**. Open up `/etc/ufw/after6.rules` file and add following code to the bottom of the file.

```conf
# BEGIN UFW AND DOCKER
*filter
:ufw6-user-forward - [0:0]
:ufw6-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -j ufw6-user-forward

-A DOCKER-USER -j RETURN -s 2001:db8:1::/64

-A DOCKER-USER -p udp -m udp --sport 53 --dport 1024:65535 -j RETURN

-A DOCKER-USER -j ufw6-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 2001:db8:1::/64
-A DOCKER-USER -j ufw6-docker-logging-deny -p udp -m udp --dport 0:32767 -d 2001:db8:1::/64

-A DOCKER-USER -j RETURN

-A ufw6-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW DOCKER BLOCK] "
-A ufw6-docker-logging-deny -j DROP

COMMIT
# END UFW AND DOCKER

```

**Step 3**. Reload your ufw service to take effect of new configuration.

```sh
sudo ufw reload

# or

sudo service ufw restart

# or

sudo systemctl restart ufw
```

**Step 4**. Download ufw-docker-automated binary

Download the [latest release](https://github.com/shinebayar-g/ufw-docker-automated/releases/latest) of the project.

**Step 5**. Run the app

To manage ufw rules, binary has to run as a root privileged user.

```sh
chmod +x ./ufw-docker-automated
./ufw-docker-automated
```

You'll most likely want to run this app in a background and at the startup of the system.
If you use **systemd** service manager _(Default since Ubuntu 16.04, Debian 8)_, here is an example.

Create and open new file on the following path `/lib/systemd/system/ufw-docker-automated.service` and copy the following content, don't forget to update the binary path.

```ini
[Unit]
Description=Ufw docker automated
Documentation=https://github.com/shinebayar-g/ufw-docker-automated
After=network-online.target ufw.service docker.service
Wants=network-online.target

[Service]
User=root
# Provide /path/to/ufw-docker-automated
ExecStart=/usr/local/bin/ufw-docker-automated
ExecReload=/usr/local/bin/ufw-docker-automated reload
Restart=on-failure
RestartSec=5s
TimeoutStartSec=3min

[Install]
WantedBy=multi-user.target
```

Then reload the systemd.

```sh
sudo systemctl daemon-reload
sudo systemctl enable ufw-docker-automated
sudo systemctl start ufw-docker-automated
```

## Feedback

If you encounter any issues please feel free to open an [issue](https://github.com/shinebayar-g/ufw-docker-automated/issues).

## Build

Requirements:

- Go 1.23 or newer, with the Go 1.24.10 toolchain selected by `go.mod`

```sh
git clone https://github.com/shinebayar-g/ufw-docker-automated.git
go build -o ufw-docker-automated github.com/shinebayar-g/ufw-docker-automated
```

Run `go test -race ./...` and `go vet ./...` to validate changes. The tests use
fake Docker/UFW clients; the optional Compose integration test only renders local
fixtures with `docker compose config` and does not start containers or alter the
firewall.
