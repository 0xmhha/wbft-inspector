# Simulator run `clock_skew`

The honest run of the `clock_skew` scenario of the wbft simulator bundle
(`conformance/sim`, wbft `d53aa88`, seed 1, the test keys of
`test/e2e`), as `TestSimulatorEvents` writes it. Node
`0xbfb4a625a69630e1fe2c1ae4824e2d4825eb7d35` runs with its wall clock
1.331 s ahead, so the other nodes receive its proposals ahead of their own
clocks.

- `events-sim-1-24667eec-1.jsonl`: the event stream of node
  `0x24667eecdc879d40c9396d604ef787f341fff494` (one run, heights 1 to 8),
  unchanged. It defers the proposals of blocks 1 and 5, 958 and 941 ms
  ahead of its clock, and accepts them when their future timers expire.
- `chain-config.json`: the chain configuration the end-to-end test gives
  the inspector for the scenario (no `allowedFutureBlockTime`, so 0).

The keys are the simulator's test keys; the files hold no secrets.
