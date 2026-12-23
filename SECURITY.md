# Security policy

The plugins read memory images, which are untrusted input: an image can come
from a compromised machine and be shaped by an attacker.

Please report privately, not in a public issue:

- an image that makes a plugin crash, hang or use unbounded memory;
- an image that makes a plugin show a connection, owner, count or time that
  is not in it, or hide one that is, without a warning;
- anything that lets an image run code or write files on the analyst's
  machine.

Use GitHub's **Report a vulnerability** button on the repository's Security
tab. Include the plugin version, the Volatility 3 version and the smallest
image or excerpt that shows the problem, or a description of how to build
one. You will get a reply within a week.

Only the latest release is supported with fixes.
