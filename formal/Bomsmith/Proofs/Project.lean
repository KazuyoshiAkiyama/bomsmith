import Bomsmith.Spdx2.Project

/-!
W5b / W6: the theorems about the document-level projection to SPDX 2.3
(`docs/mapping/spdx2-spdx3.md` §10.2). The statements are reviewed by the
user before they count as final; proofs must not weaken them.

- I2 `DescribesClosed`: `documentDescribes` names only elements written here
  or elements of a listed other document.
- I3 `RefsClosed`: both ends of every relationship resolve (the related end
  may also be NONE or NOASSERTION).
- I6 `LossComplete`: every end of an SPDX 3 relationship is either written as
  a relationship or covered by a loss of that relationship, and every node of
  a type SPDX 2.3 cannot hold has a loss.
-/

namespace Bomsmith.Spdx2

open Bomsmith.Rdf

/-- I6. -/
def LossComplete (m : Nodes) (o : Output) : Prop :=
  (∀ n ∈ m.nodes, Ctx.isRel n = true → ∀ t ∈ n.values (coreT "to"),
      (∃ r ∈ o.doc.relationships, r.source = n.subject ∧ r.target = t) ∨
      ∃ l ∈ o.losses, l.subject = n.subject) ∧
  (∀ n ∈ m.nodes, (context m).unsupported n = true → ∃ l ∈ o.losses, l.subject = n.subject)

theorem project_describes_closed (m : Nodes) : (project m).doc.DescribesClosed := by
  sorry

theorem project_refs_closed (m : Nodes) : (project m).doc.RefsClosed := by
  sorry

theorem project_loss_complete (m : Nodes) : LossComplete m (project m) := by
  sorry

/-- The P0 theorem: I2, I3 and I6 together. -/
theorem project_sound (m : Nodes) :
    let r := project m
    r.doc.DescribesClosed ∧ r.doc.RefsClosed ∧ LossComplete m r :=
  ⟨project_describes_closed m, project_refs_closed m, project_loss_complete m⟩

end Bomsmith.Spdx2
