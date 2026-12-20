# Simulator run `normal`

The honest run of the `normal` scenario of the wbft simulator bundle
(`conformance/sim`, wbft `d53aa88`, seed 1, the test keys of
`test/e2e`), as `TestSimulatorEvents` writes it:

- `events-sim-1-24667eec-1.jsonl`: the event stream of node
  `0x24667eecdc879d40c9396d604ef787f341fff494` (one run, heights 1 to 8).
- `events-sim-1-6ec929ec-1.jsonl`: the event stream of node
  `0x6ec929eceadbb91ee11394270ea90d60d11c70fe` of the same run, unchanged
  (its own PREPARE of `(5, 0)` is processed as an extra seal, seq 261).
- `blocks/`: the run's chain (`Result.Chain`, blocks 0 to 8) as block RLP
  files for `--blocks`, unchanged; the seals are the simulator's.
- `chain-config.json`: the chain configuration the end-to-end test gives
  the inspector for the scenario.

The keys are the simulator's test keys; the files hold no secrets.
