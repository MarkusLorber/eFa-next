# FastText language identification model

`lid.176.ftz`, the compressed language identification model of fastText (Meta Platforms, Inc.), from
`https://dl.fbaipublicfiles.com/fasttext/supervised-models/lid.176.ftz` (see https://fasttext.cc/docs/en/language-identification.html).
License: Creative Commons Attribution-Share-Alike 3.0 (CC BY-SA 3.0), credit: Meta Platforms, Inc., fastText; named in
THIRD-PARTY-NOTICES.md and the SBOM. eFa-next ships it unchanged in `/usr/share/eFa/fasttext/lid.176.ftz` (package eFa-next); rspamd
reads it only while the content rule *Language* is on, nothing is loaded from the network at run time.

`SHA256SUMS` pins it (the same value as `FASTTEXT_SHA256` in build/sbom.py). The Forgejo tree holds the file in
`next/usr/share/eFa/fasttext/`; the public GitHub tree leaves the binary out, and `build/build-rpms.py` then fetches it from the
address above and stops unless it has exactly this SHA-256. A newer model comes only in a separate change (fetch, compare, new pin).
