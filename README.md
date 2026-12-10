# adblockd

System-level hosts / AdGuard domain filtering for Android.

The daemon does not touch `/system/etc/hosts`, does not create a VPN, and does
not install a CA. It receives packets from the kernel through NFQUEUE, decides
per packet, and either lets the packet through, drops it, or answers a DNS query
itself.

```
Settings (native Preference UI)
        |
        v
AdBlockManagerService (system_server)
   - owns /data/misc/adblock and the rule download/update path
   - asks netd to install or remove the filter chain
        |                        \
        | unix socket             \ binder (IOemNetd)
        v                          v
     adblockd                    netd
   - nfnetlink queues 40/41    - adblock_OUTPUT chain
   - DNS / TLS / HTTP parsing  - NFQUEUE rules with --queue-bypass
   - rule snapshots
```

## Why the chain lives in netd

`adblockd` never runs `iptables`. All rules are installed by netd through the
OEM interface, so the chain uses the same xtables lock and the same ordering as
the rest of the system firewall, and a daemon crash cannot leave a half-written
ruleset behind.

## Rule model

Two independent engines, because they have different semantics:

* **hosts** maps an exact hostname to any IPv4/IPv6 address. It never covers
  subdomains. `0.0.0.0` and `::` mean "block this name".
* **AdGuard** `||example.com^` covers `example.com` and every subdomain.
  `@@||example.com^` is an exception.

Evaluation order:

```
protected names (RFC 6761/6762)
> user hosts
> user allow
> user block
> remote hosts
> remote AdGuard exceptions
> remote AdGuard blocks
> upstream
```

A downloaded source may only block unless the user trusted it with IP
redirection; otherwise its addresses are counted as `unauthorized_redirects`
and discarded.

## DNS answers

For a name with a hosts mapping:

| query | answer |
|---|---|
| `A`, mapping has IPv4 | `NOERROR` with the configured addresses, TTL 0 |
| `AAAA`, mapping has IPv6 | `NOERROR` with the configured addresses, TTL 0 |
| `A`/`AAAA`, mapping lacks that family | `NOERROR` + NODATA |
| `HTTPS`/`SVCB` for a mapped name | `NOERROR` + NODATA |
| blocked name | `NXDOMAIN` |

NODATA is deliberate: returning the real record would silently defeat the
mapping, and returning the real record for the other family lets a client fall
back to an address the user did not configure.

Replies honour the client's EDNS0 buffer size and set `TC` when the answer does
not fit. A reply that cannot be built for an explicit mapping causes the query
to be dropped rather than forwarded, so a failure never leaks the real answer.

## Files

`/data/misc/adblock/`

```
state.conf          enabled=1|0, quic=1|0, tcp=1|0
user_hosts.txt      hosts syntax
user_allow.txt      one domain per line, `@@` accepted and ignored
user_block.txt      one domain per line
sources.conf        allowRedirect<TAB>label<TAB>hostsPath<TAB>adguardPath
sources/<id>.*      downloaded rule text
```

Files are replaced atomically with `rename(2)`, so the daemon never compiles a
half-written list.

## Rule sources

The system service downloads the lists; the daemon only compiles them.

Built-in sources, both AdGuard syntax and both with a jsDelivr mirror:

| source | primary |
|---|---|
| anti-AD | `https://anti-ad.net/adguard.txt` |
| AdGuard DNS filter | `https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt` |

Update rules:

* HTTPS only, platform trust store, no bundled CA.
* Conditional requests with `ETag` / `Last-Modified`; a `304` does not rewrite
  the file.
* Mirror is tried when the primary URL fails.
* 32 MiB cap after decompression, 15 s connect and 30 s read timeouts.
* gzip is handled whether or not the server advertises it.
* Every list is written to its own file, then renamed into place, then
  `sources.conf` is rewritten and the daemon reloads: a failed download leaves
  the previous list active.
* Automatic refresh every 12 hours while filtering is on, retried after 30
  minutes on failure, and immediately when a source has never synced.
* Each source has a `kind` (`adguard` or `hosts`) so one file feeds exactly one
  parser, and a `allowRedirect` flag that gates address mapping.

## Control protocol

One line in, one line out over `/dev/socket/adblockd`:

| request | response |
|---|---|
| `PING` | `PONG` |
| `STATUS` | JSON status document |
| `RELOAD` | `OK`, or `ERR <reason>` |
| `TEST <domain>` | JSON match explanation |

Only the system uid may change configuration; the socket is `0660 system:system`
and the binder service is registered by `system_server`.

## Debugging on device

```sh
adb shell dumpsys adblock          # once the service exposes a dump
adb shell 'echo STATUS | nc -U /dev/socket/adblockd'
adb shell adblockd --base /data/misc/adblock --check
adb shell adblockd --base /data/misc/adblock --test ads.example.com
adb shell iptables -t filter -S adblock_OUTPUT
```

## Known limits

* Only `OUTPUT` is filtered. Tethering and other forwarded traffic is not.
* TLS 1.3 with ECH, and DoH inside an encrypted connection, are invisible.
* A ClientHello or HTTP head split across TCP segments is not reassembled yet;
  the packet passes through and is counted as `tcp_incomplete`.
* A TCP DNS query for a blocked name is dropped instead of answered: injecting a
  reply into an established connection would make the kernel answer with a RST.
  The lookup fails, which is the intent, but the client waits for a timeout.
* QUIC fallback drops the first UDP 443 packets so clients retry over TCP; it
  is not domain aware and is off by default.
* The system resolver caches answers; a mapping change takes effect for new
  lookups only.
