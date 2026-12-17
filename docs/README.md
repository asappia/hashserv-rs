# GitHub Pages

The [published guide](https://asappia.github.io/hashserv-rs/) combines Markdown, screenshots of the shipped portal and two Rust references. The CI workflow builds it on pull requests. Only a successful run on the default branch can deploy to the `github-pages` environment. In repository settings, choose **Pages → Build and deployment → GitHub Actions**.

## Preview locally

Install Rust, the [Linux build prerequisites](../README.md#quick-start-on-linux), Python 3.12 and Chrome or Chromium. The build looks for `google-chrome` or `chromium` on the path.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r docs/requirements.txt
bash docs/build.sh
python -m http.server --bind 127.0.0.1 --directory target/site 8000
```

Open [the preview](http://127.0.0.1:8000/). The static output is in `target/site/`. The browser test also checks deployment under `/hashserv-rs/`.

## Edit the guide

- Edit the Markdown in [guide](guide/), the [deployment guides](../deploy/) or the [test inventory](../tests/README.md). The protocol page uses the [RPC matrix](../compat/Protocol_matrix.csv).
- Edit Rust doc comments in [src](../src/). The build tests the library example and checks links with rustdoc warnings treated as errors. It runs `cargo doc --no-deps` twice. The second run uses a temporary manifest in `target/doc-server/` with only the original binary entry point to avoid a name collision.
- Capture new views using only synthetic data in [responsive.py](../tests/responsive.py). The build copies six approved images. Never add credentials, a live browser capture, the entire screenshots directory or a working deployment configuration.
- CI reuses the responsive job’s artifact via `bash docs/build.sh --use-ci-screenshots`. Preview images of the documentation itself stay in a separate Actions artifact.

Copyright © 2026 Alessandro Sappia · [GPL-2.0-only](../LICENSE)
