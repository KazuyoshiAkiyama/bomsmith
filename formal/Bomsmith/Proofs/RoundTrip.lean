import Bomsmith.Rdf.Nodes

/-!
W4: decoding a graph into nodes and encoding the nodes again gives the same
triples (`decode g = some m → encode m ≈ g`). Nothing said about a subject is
lost or invented, including triples whose predicate or class the model does
not know.
-/

namespace Bomsmith.Rdf

theorem mem_encode_iff {m : Nodes} {t : Triple} :
    t ∈ encode m ↔ ∃ n ∈ m.nodes, ∃ po ∈ n.props, t = ⟨n.subject, po.1, po.2⟩ := by
  simp [encode, Node.triples, List.mem_flatMap, List.mem_map, eq_comm]

theorem decode_encode {g : Graph} {m : Nodes} (h : decode g = some m) :
    Graph.Equiv (encode m) g := by
  unfold decode at h
  split at h
  · cases h
    intro t
    rw [mem_encode_iff]
    constructor
    · rintro ⟨n, hn, po, hpo, rfl⟩
      simp only [List.mem_map] at hn
      obtain ⟨s, -, rfl⟩ := hn
      simp only [nodeOf, List.mem_map, List.mem_filter, decide_eq_true_eq] at hpo
      obtain ⟨t', ⟨ht', hs⟩, rfl⟩ := hpo
      subst hs
      exact ht'
    · intro ht
      refine ⟨nodeOf g t.subject, ?_, (t.predicate, t.object), ?_, rfl⟩
      · simp only [List.mem_map]
        exact ⟨t.subject, by simp [subjects, List.mem_eraseDups]; exact ⟨t, ht, rfl⟩, rfl⟩
      · simp only [nodeOf, List.mem_map, List.mem_filter, decide_eq_true_eq]
        exact ⟨t, ⟨ht, rfl⟩, rfl⟩
  · cases h

end Bomsmith.Rdf
