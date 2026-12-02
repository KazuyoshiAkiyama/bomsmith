import Lean

open Lean Elab Command

/-- The axioms a finished theorem may depend on. -/
def standardAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- `#assert_standard_axioms a b c` fails unless each constant depends only
on `propext`, `Classical.choice` and `Quot.sound` (no `sorryAx`, no native
evaluation, no custom axiom). -/
elab "#assert_standard_axioms " ids:ident* : command => do
  for id in ids do
    let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let axs ← liftCoreM <| collectAxioms n
    let bad := axs.toList.filter (fun a => !standardAxioms.contains a)
    unless bad.isEmpty do
      throwError "{n} depends on non-standard axioms: {bad}"
