import Bomsmith.Spdx2.Json

/-!
P1 E1, statement for review (W5b style): writing an SPDX 2.3 document to the
JSON value and reading it back gives the same document. The text boundary
(`ofLean`, `toLean`, `Lean.Json`) is outside the statement, as the N-Triples
parser was in P0. This file is not part of the build (`lake build --wfail`
stays free of `sorry`); `lake env lean Drafts/Spdx2Json.lean` checks it.
-/

namespace Bomsmith.Spdx2.Json

theorem Doc.read_write (d : Doc) : Doc.read d.write = .ok d := by
  sorry

end Bomsmith.Spdx2.Json
