---
title: bomsmith
---

# bomsmith

bomsmith models the SPDX 3 specification in Lean 4 and builds tools on
that model. This site publishes the SPDX 2.3 to SPDX 3.0.1 conversion:
its rules and its examples.

- [Conversion rules](conversion-rules.html) state exactly what the
  conversion writes for every input field, what it drops, and what is
  proved.
- Each example page shows where each SPDX 2.3 element went in the
  SPDX 3.0.1 output, with the output embedded as a table. The inputs,
  outputs, and loss reports live in
  [`examples/`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/main/examples)
  in the repository.

## Examples

- [cli-convert](examples/cli-convert.html)
- [cli-policy](examples/cli-policy.html)
- [demo](examples/demo.html)
- [document-ref-names](examples/document-ref-names.html)
- [full](examples/full.html)
- [lossy](examples/lossy.html)
- [merge-a](examples/merge-a.html)
- [yocto-recipe-zlib](examples/yocto-recipe-zlib.html)
- [yocto-zlib](examples/yocto-zlib.html)

`lossy` is malformed on purpose. Its output is not valid SPDX 3.0.1.
