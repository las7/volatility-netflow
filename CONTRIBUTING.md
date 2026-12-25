# Contributing

Thank you for helping improve volatility-netflow.

To report a problem, use the
[bug report form](https://github.com/las7/volatility-netflow/issues/new/choose).
Do not attach memory images or full output to a public issue: they hold the
addresses, processes and often the data of the machine they came from. If a
problem can only be shown with an image, say so in the issue and a way to share
it privately can be arranged.

## Where help is wanted

- A run on a kernel, a processor or an acquisition tool that is not in the test
  report's [kernels](docs/test-report.md#4-kernel-matrix), or that is listed under
  [what has not been tested](docs/test-report.md#17-what-has-not-been-tested).
  Above all, one where `ss` was run on the machine just before the image was taken.
- The gaps listed at the end of the [kernel notes](docs/kernel-notes.md#8-not-done).

## Finding your way around the code

The files are in `plugin/linux`. The last column gives the sections of the
[kernel notes](docs/kernel-notes.md) to read first.

| File | What it does | Notes |
|---|---|---|
| `netflow.py` | The plugin `linux.netflow`: runs the steps (`NetFlow.collect()`), decides each status, prints the rows | |
| `netflow_sockets.py` | Turns the bytes of a TCP socket into a `Flow`, one for each connection | 1, 2, 5.3 |
| `netflow_owners.py` | Finds the processes that hold a socket | 3.1, 6 |
| `netflow_search.py` | Walks the kernel's tables, and searches memory for closed connections (`--scan`) | 3.2, 3.3, 5.2 |
| `netflow_dating.py` | Works out when a connection was opened, established and last used | 4.6 to 4.9 |
| `netflow_clocks.py` | Turns the kernel's clocks and sequence numbers into dates | 4.1 to 4.5, 4.8, 4.10 |
| `procio.py` | The plugin `linux.procio` | 7 |

## Making a change

1. Keep to the rules the output depends on:

   - A value that cannot be read is N/A (`None`), never 0.
   - Nothing found is dropped silently. Whatever is left out is counted or
     named in a warning that says what it costs.
   - Anything called exact must be exact on every kernel the plugin
     supports. If that cannot be guaranteed, do not claim it.

2. Format and check the code. It must run on Python 3.8, the oldest version
   Volatility 3 supports.

   ```sh
   pip install black ruff
   black plugin
   ruff check plugin
   ```

3. Compare the output before and after, on any image you have. The test report
   names [six public ones](docs/test-report.md#8-back-tests-on-images-from-other-sources).

   ```sh
   git worktree add ../before main
   vol -q -r json -p ../before/plugin -f memory.img linux.netflow --scan > before.json 2> before.log
   vol -q -r json -p plugin -f memory.img linux.netflow --scan > after.json 2> after.log
   diff before.json after.json
   diff before.log after.log
   ```

   Say in the pull request which kernels and images you ran it on, and what
   changed. The project's own test lab is not in this repository.

4. Document it:

   - every column, status and warning has a row in `docs/reference.md`, and every
     option is in the README;
   - behaviour that depends on the kernel version is stated, with its source, in
     `docs/kernel-notes.md`;
   - `CHANGELOG.md` has a line on it.

## License

Contributions are accepted under the project's license, the
[Volatility Software License 1.0](LICENSE).
