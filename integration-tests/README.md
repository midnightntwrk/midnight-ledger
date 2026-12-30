# Ledger API integration tests


`integration-tests` module contains Ledger API integration tests.
Tests are written in Typescript and use [Vitest](https://vitest.dev/) framework.
They test the ledger and ZKIR WASM packages built from the other modules of this project.

## Requirements

Besides Nodejs 22+ and Yarn, which are automatically provided by nix dev shell, the other requirements may require manual setup. Details follow.

### Proof server

Proving tests start the proof server at `result/bin/midnight-proof-server`. `yarn test:wasm` proves with the
`zkir-v4` WASM package instead.

### Compiled libraries

Build the proof server and the WASM packages using Nix (_from the project root_):

```console
$ nix build .#integration-test-deps
```

The tests link to the packages in `result/lib/node_modules/@midnightntwrk`.

## Run tests

```console
$ cd integration-tests
$ yarn clean && yarn install && yarn build && yarn test
```

or you can use the `./run_it.sh` script in the project root directory.

The ZKIR tests read the proving keys from `MIDNIGHT_PP`, which `nix develop` sets.

Random test data comes from a seed that is logged for each file in `logs/tests.log`. To replay a failure, run the
file again with that seed:

```console
$ MN_TEST_SEED=<seed> yarn vitest run <file>
```

## Run tests and generate coverage report

```shell
cd integration-tests
yarn clean && yarn install && yarn build && yarn test:coverage:prepare && yarn test:coverage
```

## Explanation

As a workaround to gather the metrics libraries source code is being copied to `lib-sources` directory by
`test:coverage:prepare` script defined in [package.json](./integration-tests/package.json).
The `yarn test:coverage` then runs the tests with code coverage.

## Results

After test execution all reports available are:

- console
- [reports](./integration-tests/reports) directory:
  - [junit](./integration-tests/reports/test-report.xml)
  - [html](./integration-tests/reports/test-report.html)
- [coverage](./integration-tests/coverage) metrics
