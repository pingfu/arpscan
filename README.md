arpscan
-------

[![build](https://github.com/Pingfu/arpscan/actions/workflows/build.yml/badge.svg)](https://github.com/Pingfu/arpscan/actions/workflows/build.yml)

For when your laptop is on the other side of the room and you want to know its ip address.

Runs on Windows, Linux and macOS (.NET 10). Doesn't need root or administrator rights. Self-contained binaries are on the [releases](https://github.com/Pingfu/arpscan/releases) page.

## usage

```
arpscan [options] [ports]

  -d, --default         Don't prompt, scan the network which owns the default route
  -a, --all             Don't prompt, scan every eligible network
  -c, --concurrency N   Simultaneous ARP probes (default 512 on Windows, 128 elsewhere)
  -h, --help            Show this help
```

With no options you get a tick list of the networks which can be scanned, with the one which owns the default route already selected. When output is redirected, or there's only one network, there's no prompt.

Only IPv4 networks on interfaces which are up are offered, and nothing larger than a /19. Selected networks are scanned at the same time.

For every host which answers, arpscan also reports:

- the vendor its MAC address is registered to (or `(randomised)` for a private address)
- which of TCP ports 22, 80 and 443 are open
- its hostname, from reverse DNS, mDNS or NetBIOS, whichever answers

Extra ports to check can be given as ports, ranges or comma separated lists:

```
arpscan 8080 5000-5010 3389,5900
```

## screenshot

```
C:\>arpscan.exe

Which networks should be scanned?

> [X] Wi-Fi                               192.168.0.21/24   254 hosts  default route
  [ ] vEthernet (Default Switch)          172.26.224.1/20  4094 hosts
  [ ] vEthernet (WSL (Hyper-V firewall))  172.29.160.1/20  4094 hosts

(<space> to toggle, <enter> to scan)

Interface  . . . . . . : Wi-Fi
Address  . . . . . . . : 192.168.0.21/255.255.255.0
Network Address  . . . : 192.168.0.0
Broadcast Address  . . : 192.168.0.255
Usable address range . : 192.168.0.1 - 192.168.0.254
Size . . . . . . . . . : 254 addresses

  192.168.0.21    [B5-9E-71-39-8F-51]  Intel Corporate                       desktop (this machine)
  192.168.0.1     [4B-37-6E-9A-A7-1D]  Example Networks Ltd      80,443      router.lan
  192.168.0.117   [AC-D1-B7-83-12-E9]  (randomised)              22          laptop.local
  Scanning ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  53% 00:00:04
```

## how it works

| Platform | Method |
| --- | --- |
| Windows | Wraps [SendARP()](https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-sendarp) |
| Linux | Sends a UDP datagram to each address so the kernel resolves it, then reads `/proc/net/arp` |
| macOS | Same as Linux, but reads the output of `arp -an` |

On Linux and macOS a host which recently left the network can still be listed until the kernel expires its cached entry.

## build

```
dotnet build src/arpscan
dotnet run --project src/arpscan
```

The vendor list is `src/arpscan/oui.txt`, generated from the IEEE registry by `tools/update-oui.ps1`.

Every merge to master is published as a release by [.github/workflows/build.yml](.github/workflows/build.yml).