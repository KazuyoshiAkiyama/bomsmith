import Bomsmith.Spdx3To2.Actors

namespace Bomsmith.Spdx2To3

theorem contributorText_splitContributor (s : String) :
    contributorText (splitContributor s).1 (splitContributor s).2 = s := by
  unfold splitContributor
  generalize splitEmail s = p
  obtain ⟨name, email⟩ := p
  dsimp only
  split
  · rename_i h; simp only [Bool.and_eq_true, beq_iff_eq] at h; exact h.2
  · simp [contributorText]

theorem isEmail_not_open {e : List Char} (h : isEmail e = true) : '(' ∉ e := by
  intro hm
  simp only [isEmail, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false] at h
  exact absurd (h.2 _ hm) (by decide)

theorem isEmail_ne_nil {e : List Char} (h : isEmail e = true) : e ≠ [] := by
  rintro rfl; simp [isEmail] at h

theorem splitEmail_text (name e : String) (h : isEmail e.toList = true) :
    splitEmail (name ++ (" (" ++ e ++ ")")) = (name, some e) := by
  have hrev : (name ++ (" (" ++ e ++ ")")).toList.reverse =
      ')' :: (e.toList.reverse ++ '(' :: ' ' :: name.toList.reverse) := by simp
  have hn : ∀ c ∈ e.toList.reverse, (c != '(') = true := by
    intro c hc
    have := isEmail_not_open h
    simp only [bne_iff_ne, ne_eq]
    rintro rfl; exact this (List.mem_reverse.1 hc)
  have ht : (e.toList.reverse ++ '(' :: ' ' :: name.toList.reverse).takeWhile (· != '(') = e.toList.reverse := by
    rw [List.takeWhile_append_of_pos hn]; simp
  have hd : (e.toList.reverse ++ '(' :: ' ' :: name.toList.reverse).dropWhile (· != '(') =
      '(' :: ' ' :: name.toList.reverse := by
    rw [List.dropWhile_append_of_pos hn]; simp
  have he : isEmail e.toList.reverse = true := by
    simpa [isEmail, List.any_reverse] using h
  have hne : e.toList.reverse.isEmpty = false := by
    simpa using isEmail_ne_nil h
  unfold splitEmail
  rw [hrev]
  simp only [ht, hd, he, hne]
  simp [dropLastSpace]

theorem splitEmail_isEmail {s n e : String} (h : splitEmail s = (n, some e)) : isEmail e.toList = true := by
  unfold splitEmail at h
  split at h
  · dsimp only at h
    split at h
    · split at h
      · simp at h
      · split at h
        · rename_i he
          simp only [Prod.mk.injEq, Option.some.injEq] at h
          rw [← h.2]; simpa [isEmail, List.any_reverse] using he
        · simp at h
    · simp at h
  · simp at h

theorem splitContributor_text_email (name e : String) (h : isEmail e.toList = true) :
    splitContributor (contributorText name (some e)) = (name, some e) ↔ name ≠ "" := by
  have hs : splitEmail (contributorText name (some e)) = (name, some e) := splitEmail_text name e h
  unfold splitContributor
  rw [hs]
  by_cases hn : name = ""
  · subst hn; simp
  · simp [hn]

theorem splitContributor_text_name (name : String) :
    splitContributor (contributorText name none) = (name, none) ↔
      ¬ ∃ n e, n ≠ "" ∧ isEmail e.toList = true ∧ name = contributorText n (some e) := by
  have ht : contributorText name none = name := by simp [contributorText]
  rw [ht]
  constructor
  · rintro h ⟨n, e, hn, he, rfl⟩
    rw [(splitContributor_text_email n e he).2 hn] at h
    simp at h
  · intro h
    have hback := contributorText_splitContributor name
    have hform : (splitContributor name).2 = none ∨ ∃ e, (splitContributor name).2 = some e ∧
        (splitContributor name).1 ≠ "" ∧ isEmail e.toList = true := by
      unfold splitContributor
      generalize hp : splitEmail name = p
      obtain ⟨n, m⟩ := p
      dsimp only
      split
      · rename_i hc
        cases m with
        | none => exact .inl rfl
        | some e =>
          refine .inr ⟨e, rfl, ?_, splitEmail_isEmail hp⟩
          simp only [Bool.and_eq_true, Bool.not_eq_true'] at hc
          rintro rfl
          simp at hc
      · exact .inl rfl
    rcases hform with hnone | ⟨e, hsome, hne, he⟩
    · rw [hnone] at hback
      exact Prod.ext (by simpa [contributorText] using hback) hnone
    · exact absurd ⟨_, e, hne, he, by rw [← hsome]; exact hback.symm⟩ h

end Bomsmith.Spdx2To3

namespace Bomsmith.Spdx3To2

open Bomsmith.Spdx2To3 (isEmail contributorText splitContributor)

theorem contributorMisread_iff (a : ActorInfo) (name : String) (hn : a.name = some name)
    (hv : ∀ e, a.email = some e → isEmail e.toList = true) :
    a.contributorMisread = true ↔
      (name = "" ∧ a.email.isSome) ∨
      (a.email = none ∧ ∃ n e, n ≠ "" ∧ isEmail e.toList = true ∧ name = contributorText n (some e)) := by
  have hm : a.contributorMisread = true ↔ splitContributor (contributorText name a.email) ≠ (name, a.email) := by
    simp [ActorInfo.contributorMisread, ActorInfo.contributor?, hn]
  rw [hm]
  cases he : a.email with
  | none => simpa using not_congr (Spdx2To3.splitContributor_text_name name)
  | some e => simpa using not_congr (Spdx2To3.splitContributor_text_email name e (hv e he))

theorem mem_of_mem_dedupAdjacent {α : Type} [BEq α] {l : List α} {a : α} (h : a ∈ dedupAdjacent l) : a ∈ l := by
  have go : ∀ (l acc : List α), a ∈ dedupAdjacent.go acc l → a ∈ acc ∨ a ∈ l := by
    intro l
    induction l with
    | nil =>
      intro acc h
      cases acc with
      | nil => simp [dedupAdjacent.go] at h
      | cons => exact .inl (by simpa [dedupAdjacent.go, or_comm] using h)
    | cons x xs ih =>
      intro acc h
      cases acc with
      | nil => have := ih _ h; grind
      | cons b acc =>
        simp only [dedupAdjacent.go] at h
        split at h <;> (have := ih _ h; grind)
  simpa using go l [] h

theorem emailOf_isEmail {byKey : Std.HashMap Rdf.Term Rdf.Node} {n : Rdf.Node} {e : String}
    (h : emailOf byKey n = some e) : isEmail e.toList = true := by
  have hm := mem_of_mem_dedupAdjacent (List.mem_of_mem_head? h)
  simp only [sortOn, List.mem_mergeSort, List.mem_filter] at hm
  exact hm.2

end Bomsmith.Spdx3To2
