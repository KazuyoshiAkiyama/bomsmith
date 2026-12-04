import Bomsmith.Proofs.TagValue.Lex

/-!
P1 E1, statements for review (W5b style): SPDX 2.3 tag-value.

`readLines_writeLines` (approved by the user on 2026-12-05; proof in progress).
Its lexical half, `lexLines_renderLines`, is proved in
`Bomsmith/Proofs/TagValue/Lex.lean`. Both speak about the lines of a file; splitting
text at line feeds (`readText`, `writeText`) is outside, as `Lean.Json` is for
JSON. Definitions to read with it (`Bomsmith/Spdx2/TagValue.lean`):

* `tvNorm d`: what tag-value holds of `d` (no `documentDescribes` and
  `hasFiles`: they become relationships; files in the order written; a
  `CONTAINS` relationship for each file written after a package);
* `tvOk d`: the conditions for an exact round trip.

Not part of the build (`lake build --wfail` stays free of `sorry`); checked
with `lake env lean Drafts/TagValue.lean`. Before proving, the statement was
tested: `oracle spdx2-tv-fuzz` (one million random documents, 181 046 with
`tvOk`, no counterexample) and 33 real files.
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

/-- E1 (tag-value): writing a document and reading it back gives what
tag-value holds of it, without warnings. -/
theorem readLines_writeLines (d : Doc) (h : tvOk d = true) :
    readLines (writeLines d) = (tvNorm d, []) := by
  sorry

end Bomsmith.Spdx2.TagValue
