# metrics

Turns the observer's events into Prometheus metrics. Modelled on the
metrics tool of peer-observer: subscribe to NATS, count and sample, serve
`/metrics` over HTTP.

```sh
cargo run --release --bin p2p-observer-metrics        # NATS at localhost:4222, metrics at 127.0.0.1:8282
curl -s 127.0.0.1:8282/metrics
```

By default every network's events are followed and every series carries a
`network` label; `--network` narrows that. The same scrape config as any
other target:

```yaml
scrape_configs:
  - job_name: p2p-observer
    static_configs:
      - targets: ["127.0.0.1:8282"]
```

## Two groups

The **infrastructure** metrics are about the pipeline from the observer to
here, and answer "is the data complete and current?":

- `events_total` and `event_bytes_total` by event kind: what arrives, and
  how much of it.
- `event_delay_seconds`: the event's timestamp against its arrival here.
  Queueing in the observer and NATS, plus any clock difference.
- `observer_dropped_events` and `..._by_kind`: what the observer failed to
  hand to its publisher, as reported on every event. Address announcements
  are shed first and are the expected entry; anything else is a loss the
  drop policy did not intend.
- `observer_restarts_total`: the instance id changing between two events.
- `undecodable_events_total`, `last_event_timestamp_seconds`,
  `start_timestamp_seconds`.
- `connection_attempts_total{result="our_fault"}`: attempts that said
  nothing about the peer, by what was wrong on our side -- the Tor proxy
  down, a network unreachable.
- `observer_open_connections`, `observer_dialing_attempts`,
  `observer_addresses` by class, `observer_header_tip_height` and
  `observer_chain_tips`: the observer's state right now, asked of it rather
  than counted from events. See below.

The **network** metrics are what the events say about the peers:

- Attempts and sessions: `connection_attempts_total` by result and reason,
  `connection_setup_seconds`, `session_duration_seconds`,
  `session_messages_total` by command, `unsolicited_pongs_total`, and
  `silent_sessions_total`, sessions in which the peer sent nothing after the
  handshake. A fleet that connects, says nothing and hangs up on a timer is
  invisible in the handshake counts and plain here.
- Handshakes: `handshakes_total` by transport, and the peer's claims by user
  agent, protocol version, service bit and feature; `handshake_clock_skew_seconds`;
  `handshake_height_delta` against `best_height`, the highest height any
  announcement has carried.
- The path: `ping_rtt_seconds` and the kernel's view of the socket at the
  pong, `ping_tcp_*`.
- Blocks: `block_announcements_total` and `blocks_total` by message type,
  `block_propagation_seconds` (how long after the first sighting each further
  peer announced a block), the shape of compact blocks, probe steps. All
  three carry `height`, `known` or `unknown`: whether the observer's header
  tree could place the block. Another chain on this network's magic
  announces blocks the tree refuses, and the dashboards keep those apart.
- Policy: `fee_filter_sat_per_kvb`, `send_cmpct_total` by mode and version.
- Gossip: announcements by message, entries by network and service bit, the
  age of what is announced, what the rate limit discarded, self-announcements.

Every series has its help text in the output; `curl` it for the full list.

## Every series is bounded

A Prometheus series is kept for every label combination ever seen, and some
labels come from the peer. Those are normalised and then capped:

- The user agent loses its parenthesised comments and slashes:
  `/Satoshi:28.1.0(foo)/` is `Satoshi:28.1.0`, and
  `/Satoshi:28.1.0/Knots:20250305/` keeps both segments. After the first
  128 distinct values on a network, a new one counts as `other`.
- Protocol versions are capped the same way, at 32.
- A message command outside the known P2P commands is `other`.
- A service bit without a name is `bit_<n>`: at most 64 values, and the
  unnamed one is exactly the one worth seeing. A field with every bit set
  is `all`, one label rather than sixty-four: it is a filled-in field from a
  few sources, not a peer advertising every service, and split into bits it
  put the same hundreds of thousands of entries on every unnamed bit.

There is no per-peer or per-connection series: nothing is labelled by
address, ASN or connection id.

## What the tool keeps

Nothing per connection. Each event is a counter increment or a histogram
sample on its own, which is what makes the tool indifferent to how many
connections the observer has. What it does remember, per network, is small:
which observer run is sending, the best height announced, and the first
sighting of the last 64 blocks.

That last one is what `block_propagation_seconds` is measured from: the
announcement the observer marked as the first it heard of the block is the
zero, and every later announcement of the same hash is a sample. A block
whose first sighting this tool did not see -- it started later, or that
event was dropped -- yields no samples.

Open connections are not counted from events. That would need the tool to
remember every connection from its handshake to its result and to guess at
the ones that were open when it started.

## What the observer is asked

The observer already knows how many sessions are open, so it is asked: every
`--rpc-interval-secs`, 30 by default, the tool calls `addresses.info` and
`headertree.tips` on the RPC of every network it has seen an event from, and
of the one named with `--network` whether or not it has sent anything. A
network is asked for the first time as soon as its first event arrives.

- `observer_open_connections` and `observer_dialing_attempts`: sessions open
  and attempts in flight.
- `observer_addresses{class}`: the address book, by `unknown`, `good`,
  `was_good` and `bad`. The four add up to its size.
- `observer_header_tip_height` and `observer_chain_tips`: the active tip of
  the header tree, and how many tips it holds. More than one tip is a branch
  the tree has headers of.
- `observer_rpc_polls_total` by method and result, `ok`, `timeout` or
  `error`.

These are gauges of somebody else's state, so a poll that fails removes
what it would have set instead of leaving the last answer in place: an
observer that has stopped answering shows as no data, not as the number of
connections it had when it last did. `--rpc-interval-secs 0` turns the
polling off, and none of these series then exist.

## Dashboards

`dashboards/overview/home.json` is the page to start from: how the observer
is doing, on one screen and then some. From the top, whether it is running
(the age of the last event, open connections, the event rate and delay,
what was dropped, restarts), whom it reaches (open connections and the
address book over time, how attempts end and why they fail), whether it
follows the chain (the header tip against the best height announced, block
propagation, announcements the tree could not place), how sessions end and
what the path to peers looks like, who is out there, the address gossip,
and the pipeline itself.

It has a `network` variable, where the playlist dashboards split every
panel by network instead. Most panels link to the playlist dashboard that
goes into the same question, at the top right of the panel. To make it
Grafana's home page, point `default_home_dashboard_path` in the
`[dashboards]` section of the Grafana configuration at the file. It is
tagged `p2p-observer` and not `p2p-observer-playlist`, so it stays out of
the playlist.

The tiles for open connections, the header tip and the chain tips read the
gauges the tool polls from the observer, and show `no data` while it does
not answer.

`dashboards/playlist/` holds Grafana dashboards for a playlist, one per
question: each has a single panel and a description, and is tagged
`p2p-observer-playlist` plus a topic (`pipeline`, `connections`,
`handshakes`, `pings`, `blocks`, `feefilter`, `compact-blocks`, `addr`).
Grafana builds a playlist from a tag, so the whole set is one playlist and
a topic is a smaller one. Every panel splits by `network`; all times are
UTC.

The description is a dashboard link with the `doc` icon and `#` as its
URL, which Grafana shows at the top of the dashboard and which goes nowhere
when clicked. Its title is the text, a few sentences on what the dashboard
shows and why it might matter. Grafana does not wrap it, so it stays short.
The same convention as peer-observer's dashboards.

The dashboards reference the Prometheus datasource by the uid
`prometheus-p2p-observer`, so they can be provisioned without editing:
give the datasource that uid, for instance in a provisioning file:

```yaml
apiVersion: 1
datasources:
  - name: p2p-observer
    type: prometheus
    uid: prometheus-p2p-observer
    url: http://127.0.0.1:9090
```

A test checks every dashboard for the description, UTC and the datasource
uid; a playlist dashboard for its single panel and tag; and the overview
for filtering every series by `$network` and linking only to dashboards
that exist. It lists them:

```
cargo test -p metrics --test dashboards -- --nocapture
```

## Usage

```
Serve Prometheus metrics computed from p2p-observer events

Usage: p2p-observer-metrics [OPTIONS]

Options:
  -a, --nats-url <NATS_URL>
          The NATS server to subscribe to [default: nats://localhost:4222]
  -n, --network <NETWORK>
          Only events of this network; all networks by default
  -l, --listen <LISTEN>
          The address the HTTP server listens on; the metrics are at /metrics [default: 127.0.0.1:8282]
      --rpc-interval-secs <RPC_INTERVAL_SECS>
          Seconds between two polls of the observer's RPC for its open connections, address book and header tree; 0 turns the polling off [default: 30]
  -h, --help
          Print help
  -V, --version
          Print version
```

`RUST_LOG` sets the log level, `info` by default.
