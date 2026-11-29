# 0.0.8 release note

PyPI snapshots the README into each uploaded version's project page, so credits
and advisory links added to the README *after* 0.0.7 was published are not yet
reflected on https://pypi.org/project/codesafe/. They appear on PyPI with the
next upload.

This note records what changes on the PyPI project page when 0.0.8 is published,
so the reporters can be told exactly when their credit becomes visible there.

## Credits appearing on PyPI for the first time in 0.0.8

- **Juan Lucas Armendares** of **Sunplace Solutions** - reported the
  result-deserialization RCE (GHSA-2565-87hp-2588).
- **[@stilwel](https://github.com/stilwel)** - reported the `str.format`
  replacement-field traversal (GHSA-h6v8-q8xm-2cvq).

Both were added to the README after the 0.0.7 upload. They are already visible
on GitHub in the [Security Advisory](README.md#security-advisory) section and
the v0.0.7 changelog.

## Also new on the PyPI page in 0.0.8

- The `str.format` replacement-field traversal section (affected 0.0.3 - 0.0.6,
  fixed 0.0.7) and its advisory link.
- The GHSA IDs `GHSA-2565-87hp-2588` and `GHSA-h6v8-q8xm-2cvq` replacing the
  "GHSA to be assigned" / "advisory pending" placeholders in the advisory
  table.
- The `SECURITY.md` note documenting the email reporting fallback, and the
  request to check spam for replies.

## Publishing

Any tag pushed triggers `.github/workflows/build_and_publish.yml`, which requires
the tag to equal the version in `pyproject.toml`. There are no GitHub Releases
in this repository - PyPI is the only release surface, and GitHub is the
canonical README and advisory home.
