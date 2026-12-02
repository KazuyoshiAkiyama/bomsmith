import Bomsmith

/-! `lake test`: building this file checks the axioms of the main theorems. -/

open Bomsmith.Model in
#assert_standard_axioms Class.mem_all Class.ofIri?_iri

open Bomsmith.Rdf in
#assert_standard_axioms decode_encode

def main : IO UInt32 := pure 0
