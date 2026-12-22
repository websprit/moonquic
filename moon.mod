name = "websprit/moonquic"

version = "0.4.2"

readme = "README.md"

repository = "https://github.com/websprit/moonquic"

license = "Apache-2.0"

keywords = [
  "quic",
  "quic-transport",
  "transport",
  "udp",
  "http3",
  "rfc9000",
  "rfc9001",
  "rfc9002",
  "rfc9221",
  "rfc9438",
  "congestion-control",
  "newreno",
  "cubic",
  "bbr",
  "loss-recovery",
  "datagram",
  "0-rtt",
  "early-data",
  "connection-migration",
  "path-validation",
  "stateless-reset",
  "client",
  "tls13",
  "retry",
  "multipath",
  "pacing",
  "address-validation",
  "version-negotiation",
  "packet-recovery",
  "probe-timeout",
  "stream-multiplexing",
  "rfc9369",
  "rfc9368",
  "quic-v2",
  "version-2",
  "moonbit",
]

description = "MoonQUIC fork with stream priorities, feedback scheduling and congestion control for LunaCast."

import {
  "moonbitstack/moontls@0.10.5",
  "moonbitstack/mooncred@0.8.2",
  "moonbitstack/mooncrypt@0.5.3",
  "moonbitstack/moonvar@0.3.2",
}

source = "src"
