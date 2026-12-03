import Bomsmith.Spdx2.TagValue

/-!
P1 E1, statements for review (W5b style): SPDX 2.3 tag-value.

`readLines_writeLines` is the statement to approve. `lexLines_renderLines` is
the lexical half it rests on. Both speak about the lines of a file; splitting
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

/-- A tag as `toLines` writes them: not empty, no colon, no white space, not a
comment. -/
def tagOk (t : String) : Bool :=
  isWord t && !t.toList.contains ':' && t.toList.head? != some '#'

/-- Lexical layer: rendering lines and lexing them gives the lines back,
without warnings. -/
theorem lexLines_renderLines (ls : List Line)
    (h : ∀ l ∈ ls, tagOk l.tag = true ∧ valueOk l.value = true) :
    (lexLines (renderLines ls)).2 = [] ∧ (lexLines (renderLines ls)).1.map (·.2) = ls := by
  sorry

/-- E1 (tag-value): writing a document and reading it back gives what
tag-value holds of it, without warnings. -/
theorem readLines_writeLines (d : Doc) (h : tvOk d = true) :
    readLines (writeLines d) = (tvNorm d, []) := by
  sorry

end Bomsmith.Spdx2.TagValue
