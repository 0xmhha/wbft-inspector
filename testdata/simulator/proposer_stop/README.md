# Simulator run `proposer_stop`

The honest run of the `proposer_stop` scenario of the wbft simulator bundle
(`conformance/sim`, wbft `d53aa88`, seed 1, the test keys of `test/e2e`),
as `TestSimulatorEvents` writes it. The scenario stops a round-0 proposer,
so node `0x6ec929eceadbb91ee11394270ea90d60d11c70fe` proposes block 5 in
round 1, with a justification of three ROUND-CHANGEs.

- `blocks/`: the run's chain (`Result.Chain`) from block 0 to block 5 as
  block RLP files for `--blocks`, unchanged.
- `frames/`: the R-01 frame dump of node `0x6ec929ec…` for height 5,
  written by `wbft-journal export --format r01 --from 5 --to 5` (wbft
  `d53aa88`) from the node's journal of the run, unchanged.
- `events-sim-1-6ec929ec-1.jsonl`: the event stream of node `0x6ec929ec…`
  (one run, heights 1 to 9), unchanged.
- `chain-config.json`: the chain configuration the end-to-end test gives
  the inspector for the scenario.

The keys are the simulator's test keys; the files hold no secrets.
