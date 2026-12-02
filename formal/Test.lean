import Bomsmith

/-! `lake test`: building this file checks the axioms of the main theorems. -/

open Bomsmith.Model in
#assert_standard_axioms Class.mem_all Class.ofIri?_iri

open Bomsmith.Rdf in
#assert_standard_axioms decode_encode

open Bomsmith.Spdx2 in
#assert_standard_axioms project_sound ref_resolves project_describes_closed project_refs_closed
  project_loss_complete

def main : IO UInt32 := pure 0
