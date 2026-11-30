# Labs integration glue (x/integration)

Experimental. Runs the Panurus integration test framework (NWO) against the labs extensions.
Status: the ZKAT-SNARK suite in `token/fungible/zkatsnarkchaguar` on the Chaguar (fabric-x) backend.

## Layout

| Path | Content |
| --- | --- |
| `nwo/token/zkatsnark`, `nwo/token/factory.go` | Registers the `zkatsnarkv1` driver in the Panurus token platform without patching Panurus. |
| `nwo/token/chaguarzkatsnark` | Chaguar backend wrapper that skips transient TMSs. |
| `nwo/token/generators/{crypto,pp}/zkatsnarkv1` | Crypto material and public parameters generators. |
| `token/common/sdk/chaguarzkatsnark` | Node SDK with the ZKAT-SNARK and fabtoken drivers. |
| `token/fungible` | Fork of the Panurus `integration/token/fungible` packages (see below). |
| `token/fungible/zkatsnarkchaguar` | The ginkgo suite (labels T1 to T18). |
| `cmd/tokengen` | tokengen with `gen zkatsnarkv1` and `update zkatsnarkv1`. NWO builds it. |

## Fork of `integration/token/fungible`

`token/fungible` (`support.go`, `tests.go`, `wmp.go`, `topology`, `views`, `sdk`) is copied from Panurus
commit `8c17a088210e` (main, 2026-11-30). The changes are the ZKAT-SNARK cases (driver switch, PPM and wallet
factories), longer timeouts, `TestTokensUpgradeWithAlias` and `TestLocalTokensUpgradeWithAlias`, and the
labs `setDefaultParams`. To re-sync, diff against the same files at a newer Panurus commit and re-apply.

## Run

The suite needs Docker, the Fabric binaries in `FAB_BINS` (with `fabric-x/fxconfig` and `fabric-x/configtxgen`),
the committer test node image, and `ginkgo`.

```
make download-fabric fxconfig configtxgen integration-docker-images
make integration-tests-chaguar-zkatsnark-t1      # one label
make integration-tests-chaguar-zkatsnark TEST_FILTER="T1 || T2"
```

The module is not in `GO_MODULES`: `make unit-tests` must not start the suites.

## Limits

- The module requires the labs driver through a relative `replace` (the driver is not tagged).
- Panurus does not provide `DefaultReceiveTimeout` as an option: proving time can exceed the 10 s session timeout.
- A Panurus ZKAT-SNARK driver, identifier or port block would collide with the labs copies.
