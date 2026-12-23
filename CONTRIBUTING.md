# Contributing

Thank you for helping improve volatility-netflow. Bug reports, kernel
coverage reports and fixes are all welcome.

## Reporting a problem

Open an issue with:

- the plugin's output, with `-vv`, and the exact command;
- the Volatility 3 version (the first line `vol` prints) and the plugin
  version (the `_version` in `plugin/linux/netflow.py`);
- the kernel version (`linux.banners`), the distribution and the
  architecture;
- how the image was taken (AVML, LiME, a hypervisor's dump, ...), and where
  the symbol file came from.

Do not attach memory images or full output to a public issue: they contain
the addresses, processes and often the data of the machine they came from.
If a problem can only be shown with an image, say so in the issue and a way
to share it privately can be arranged.

## Making a change

1. Keep to the existing style. Code is formatted with
   [black](https://github.com/psf/black) and checked with
   [ruff](https://github.com/astral-sh/ruff), using the settings in
   `pyproject.toml`:

   ```sh
   pip install black ruff
   black plugin
   ruff check plugin
   ```

   Code must run on Python 3.8, the oldest version Volatility 3 supports.

2. Follow the rules the plugins' output depends on:

   - A value that cannot be read is N/A (`None`), never 0.
   - Nothing found is dropped silently. Whatever is left out is counted or
     named in a warning that says what it costs.
   - Anything called exact must be exact on every kernel the plugin
     supports. If that cannot be guaranteed, do not claim it.
   - Behaviour that depends on the kernel version is stated, with its
     source, in `docs/kernel-notes.md`.

3. Document what users see. Every column, status and warning has a row in
   `docs/reference.md`, and every option is in the README.

4. In the pull request, say which kernels and images the change was run on,
   and what the output was before and after.

## License

Contributions are accepted under the project's license, the
[Volatility Software License 1.0](LICENSE).
