# sec-suite PwnDoc images (unofficial)

Unmodified builds of [PwnDoc](https://github.com/pwndoc/pwndoc) (MIT) backend and frontend, made from upstream source because upstream doesn't publish images. They're rebuilt weekly. Each image is tagged `latest` and `upstream-<commit>`.

Built for [sec-suite](https://github.com/joshsalvi/sec-suite) but usable on their own with upstream's compose layout. Service names `mongodb` and `pwndoc-backend` are hard-coded upstream.

> Upstream ships the same self-signed TLS key in every copy. Put PwnDoc behind your own reverse proxy (sec-suite does this with Traefik), or mount your own certificates.

Not affiliated with the PwnDoc project. Report PwnDoc bugs upstream and image or build problems at https://github.com/joshsalvi/sec-suite/issues.
