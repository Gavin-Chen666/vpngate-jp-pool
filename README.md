# vpngate-jp-pool

Auto-refreshed Mihomo proxy-provider pool of Japan VPN Gate volunteer
OpenVPN (TCP) nodes, generated every 6 hours by GitHub Actions.

`pool.yaml` contains only public VPN Gate node data (public `vpn`/`vpn`
account). It contains no private subscription, password, or personal
configuration. Use it as a `proxy-providers` source in Mihomo, ideally
behind an overseas front via `override.dialer-proxy`.

Node source: VPN Gate public list. Exit quality varies; volunteer nodes
can disappear at any time. Do not use for important accounts or payments.
