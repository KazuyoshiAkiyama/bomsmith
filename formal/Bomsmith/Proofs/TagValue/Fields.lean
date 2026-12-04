import Std.Data.String.ToNat
import Bomsmith.Proofs.TagValue.Lex

/-!
P1 E1: the values of tag-value that hold several fields on one line
(checksums, references, relationships, the verification code, snippet
ranges) read back as written, under the conditions of `tvOk`.
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

theorem isWord_iff {s : String} :
    isWord s = true ↔ s.toList ≠ [] ∧ ∀ x ∈ s.toList, isWs x = false := by
  simp only [isWord, Bool.and_eq_true, Bool.not_eq_true']
  constructor
  · rintro ⟨he, hws⟩
    refine ⟨fun hnil => ?_, fun y hy => ?_⟩
    · have : s = "" := by rw [← String.ofList_toList (s := s), hnil]
      rw [String.isEmpty_iff.2 this] at he
      exact absurd he (by decide)
    · cases hw : isWs y with
      | false => rfl
      | true =>
        have : s.toList.any isWs = true := List.any_eq_true.2 ⟨y, hy, hw⟩
        rw [this] at hws; exact absurd hws (by decide)
  · rintro ⟨hne, hws⟩
    refine ⟨?_, ?_⟩
    · cases he : s.isEmpty with
      | false => rfl
      | true =>
        have := String.isEmpty_iff.1 he
        subst this
        exact absurd rfl hne
    · cases ha : s.toList.any isWs with
      | false => rfl
      | true =>
        obtain ⟨y, hy, hw⟩ := List.any_eq_true.1 ha
        rw [hws y hy] at hw; exact absurd hw (by decide)

theorem not_mem_of_contains_false {c : Char} {l : Chars} (h : l.contains c = false) : c ∉ l := by
  intro hm
  rw [List.contains_iff_mem.2 hm] at h
  exact absurd h (by decide)

theorem trim_cons_ws {x : Char} {s : Chars} (h : isWs x = true) : trim (x :: s) = trim s := by
  rw [trim, trimLeft_cons_of_ws h]; rfl

/-- A word followed by one white space, trimmed, is the word. -/
theorem trim_append_ws {w : Chars} {c : Char} (hc : isWs c = true)
    (hw : ∀ x ∈ w, isWs x = false) (hne : w ≠ []) : trim (w ++ [c]) = w := by
  cases w with
  | nil => exact absurd rfl hne
  | cons x xs =>
    have hl : trimLeft (x :: xs ++ [c]) = x :: xs ++ [c] :=
      trimLeft_cons_of_not_ws (hw x (by simp))
    rw [trim, hl, trimRight]
    have hrev : (x :: xs ++ [c]).reverse = c :: (x :: xs).reverse := by simp
    rw [hrev]
    cases hr : (x :: xs).reverse with
    | nil => simp at hr
    | cons y ys =>
      have hy : isWs y = false := hw y (List.mem_reverse.1 (by rw [hr]; simp))
      simp only [List.dropWhile, hc, hy]
      rw [← hr]; simp

/-! ### Checksums -/

theorem checksumOf_checksumText (c : Checksum) (h : checksumOk c = true) :
    checksumOf (checksumText c).toList = some c := by
  simp only [checksumOk, Bool.and_eq_true, Bool.not_eq_true'] at h
  obtain ⟨⟨ha, hcol⟩, hv⟩ := h
  obtain ⟨_, haw⟩ := isWord_iff.1 ha
  obtain ⟨_, hvw⟩ := isWord_iff.1 hv
  have hc : ':' ∉ c.algorithm.toList := not_mem_of_contains_false hcol
  have e : (checksumText c).toList = c.algorithm.toList ++ ':' :: ' ' :: c.checksumValue.toList := by
    simp [checksumText]
  have t2 : trim (' ' :: c.checksumValue.toList) = c.checksumValue.toList := by
    rw [trim_cons_ws (by decide)]; exact trim_of_no_ws hvw
  rw [e, checksumOf, splitOnce_append _ hc]
  simp [trim_of_no_ws haw, t2]

theorem checksumOf_nil : checksumOf [] = none := rfl

/-! ### References to other documents -/

theorem externalDocumentRefOf_text (r : ExternalDocumentRef)
    (h : (isWord r.externalDocumentId && isWord r.spdxDocument && r.checksum.all checksumOk) = true) :
    externalDocumentRefOf (externalDocumentRefText r).toList = some r := by
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨hi, hn⟩, hc⟩ := h
  obtain ⟨hine, hiw⟩ := isWord_iff.1 hi
  obtain ⟨hnne, hnw⟩ := isWord_iff.1 hn
  obtain ⟨id, ns, cs⟩ := r
  cases cs with
  | none =>
    have e : (externalDocumentRefText ⟨id, ns, none⟩).toList = id.toList ++ ' ' :: ns.toList := by
      simp [externalDocumentRefText]
    rw [e, externalDocumentRefOf, words_word_ws (by decide) hiw hine, words_word hnw hnne]
    simp [joinWith, checksumOf_nil]
  | some c =>
    have hco : checksumOk c = true := by simpa using hc
    have hck := checksumOf_checksumText c hco
    simp only [checksumOk, Bool.and_eq_true, Bool.not_eq_true'] at hco
    obtain ⟨⟨ha, _⟩, hv⟩ := hco
    obtain ⟨hane, haw⟩ := isWord_iff.1 ha
    obtain ⟨hvne, hvw⟩ := isWord_iff.1 hv
    have hct : (checksumText c).toList = c.algorithm.toList ++ ':' :: ' ' :: c.checksumValue.toList := by
      simp [checksumText]
    have haw' : ∀ x ∈ c.algorithm.toList ++ [':'], isWs x = false := by
      intro x hx
      rcases List.mem_append.1 hx with hx | hx
      · exact haw x hx
      · have : x = ':' := by simpa using hx
        subst this; decide
    have e : (externalDocumentRefText ⟨id, ns, some c⟩).toList =
        id.toList ++ ' ' :: (ns.toList ++ ' ' ::
          ((c.algorithm.toList ++ [':']) ++ ' ' :: c.checksumValue.toList)) := by
      simp [externalDocumentRefText, hct]
    rw [e, externalDocumentRefOf, words_word_ws (by decide) hiw hine,
      words_word_ws (by decide) hnw hnne, words_word_ws (by decide) haw' (by simp),
      words_word hvw hvne]
    have hj : joinWith ' ' [c.algorithm.toList ++ [':'], c.checksumValue.toList] =
        (checksumText c).toList := by
      simp [joinWith, hct]
    simp only [hj, hck]
    simp

/-! ### External references and relationships -/

theorem externalRefOf_text (r : ExternalRef)
    (h : (isWord r.referenceCategory && isWord r.referenceType && isWord r.referenceLocator) = true) :
    externalRefOf (externalRefText r).toList = some { r with comment := none } := by
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨hc, ht⟩, hl⟩ := h
  obtain ⟨hcne, hcw⟩ := isWord_iff.1 hc
  obtain ⟨htne, htw⟩ := isWord_iff.1 ht
  obtain ⟨hlne, hlw⟩ := isWord_iff.1 hl
  have e : (externalRefText r).toList = r.referenceCategory.toList ++ ' ' ::
      (r.referenceType.toList ++ ' ' :: r.referenceLocator.toList) := by
    simp [externalRefText]
  rw [e, externalRefOf, words_word_ws (by decide) hcw hcne, words_word_ws (by decide) htw htne,
    words_word hlw hlne]
  simp [joinWith]

theorem relationshipOf_text (r : Relationship)
    (h : (isWord r.spdxElementId && isWord r.relationshipType && isWord r.relatedSpdxElement) = true) :
    relationshipOf (relationshipText r).toList = some { r with comment := none } := by
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨ha, ht⟩, hb⟩ := h
  obtain ⟨hane, haw⟩ := isWord_iff.1 ha
  obtain ⟨htne, htw⟩ := isWord_iff.1 ht
  obtain ⟨hbne, hbw⟩ := isWord_iff.1 hb
  have e : (relationshipText r).toList = r.spdxElementId.toList ++ ' ' ::
      (r.relationshipType.toList ++ ' ' :: r.relatedSpdxElement.toList) := by
    simp [relationshipText]
  rw [e, relationshipOf, words_word_ws (by decide) haw hane, words_word_ws (by decide) htw htne,
    words_word hbw hbne]
  simp

/-! ### `FilesAnalyzed` -/

theorem toLower_true : "true".toLower = "true" := by
  apply String.toList_inj.1
  rw [String.toLower, String.toList_map]
  decide

theorem toLower_false : "false".toLower = "false" := by
  apply String.toList_inj.1
  rw [String.toLower, String.toList_map]
  decide

/-! ### Numbers -/

theorem isWs_of_isDigit {c : Char} (h : c.isDigit = true) : isWs c = false := by
  cases hw : isWs c with
  | false => rfl
  | true =>
    simp only [isWs, Bool.or_eq_true, beq_iff_eq] at hw
    rcases hw with ((rfl | rfl) | rfl) | rfl <;> exact absurd h (by decide)

theorem digits_of_toString (n : Nat) :
    ∀ c ∈ (toString n).toList, isWs c = false ∧ c ≠ ':' := by
  intro c hc
  have hd : c.isDigit = true := by
    rw [Nat.toString_eq_repr, Nat.toList_repr] at hc
    exact Nat.isDigit_of_mem_toDigits (by decide) (by decide) hc
  refine ⟨isWs_of_isDigit hd, ?_⟩
  rintro rfl
  exact absurd hd (by decide)

theorem toNat?_toString (n : Nat) : (toString n).toNat? = some n := by
  rw [Nat.toString_eq_repr]; exact Nat.toNat?_repr n

/-- `a:b` read as two numbers. -/
theorem rangeOf_text (byte : Bool) (file : String) (a b : Nat) :
    rangeOf byte file (s!"{a}:{b}").toList =
      some { startPointer := { reference := some file, offset := if byte then some a else none,
                               lineNumber := if byte then none else some a },
             endPointer := { reference := some file, offset := if byte then some b else none,
                             lineNumber := if byte then none else some b } } := by
  have e : (s!"{a}:{b}").toList = (toString a).toList ++ ':' :: (toString b).toList := by
    show (toString a ++ ":" ++ toString b).toList = _
    simp
  have ha : ':' ∉ (toString a).toList := fun hm => (digits_of_toString a _ hm).2 rfl
  have ta : trim (toString a).toList = (toString a).toList :=
    trim_of_no_ws fun x hx => (digits_of_toString a x hx).1
  have tb : trim (toString b).toList = (toString b).toList :=
    trim_of_no_ws fun x hx => (digits_of_toString b x hx).1
  rw [e, rangeOf, splitOnce_append _ ha]
  simp only [ta, tb, S_toList, toNat?_toString]

/-- A range that `tvOk` accepts is written and read back. -/
theorem rangeLine_rangeOf (file : String) (r : Range) (h : rangeOk file r = true) :
    ∃ byte v, rangeLine r = some ⟨if byte then "SnippetByteRange" else "SnippetLineRange", v⟩ ∧
      rangeOf byte file v.toList = some r := by
  obtain ⟨⟨r1, o1, l1⟩, ⟨r2, o2, l2⟩⟩ := r
  simp only [rangeOk, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, ite_true, Bool.false_eq_true,
    ite_false, Option.isSome_iff_exists, Option.isNone_iff_eq_none] at h
  rcases h with ⟨⟨rfl, ⟨a, rfl⟩, rfl⟩, ⟨rfl, ⟨b, rfl⟩, rfl⟩⟩ | ⟨⟨rfl, rfl, ⟨a, rfl⟩⟩, ⟨rfl, rfl, ⟨b, rfl⟩⟩⟩
  · exact ⟨true, s!"{a}:{b}", rfl, by rw [rangeOf_text]; rfl⟩
  · exact ⟨false, s!"{a}:{b}", rfl, by rw [rangeOf_text]; rfl⟩

/-! ### The verification code -/

theorem splitOn_append_cons {c : Char} {a : Chars} (b : Chars) (h : c ∉ a) :
    splitOn c (a ++ c :: b) = a :: splitOn c b := by
  induction a with
  | nil => simp [splitOn]
  | cons x a ih =>
    have hx : x ≠ c := fun e => h (by simp [e])
    simp [splitOn, hx, ih (fun m => h (List.mem_cons_of_mem _ m))]

/-- The excluded files, written with `, ` between them after a space. -/
theorem splitOn_comma_intercalate (fs : List Chars) (hne : fs ≠ [])
    (hc : ∀ f ∈ fs, ',' ∉ f) :
    splitOn ',' (' ' :: [',', ' '].intercalate fs) = fs.map (' ' :: ·) := by
  induction fs with
  | nil => exact absurd rfl hne
  | cons f rest ih =>
    cases rest with
    | nil =>
      have : ',' ∉ ' ' :: f := by
        intro hm
        rcases List.mem_cons.1 hm with e | hm
        · exact absurd e (by decide)
        · exact hc f (by simp) hm
      simp [List.intercalate, List.intersperse, splitOn_of_not_mem this]
    | cons g gs =>
      have hf : ',' ∉ ' ' :: f := by
        intro hm
        rcases List.mem_cons.1 hm with e | hm
        · exact absurd e (by decide)
        · exact hc f (by simp) hm
      have e : ' ' :: [',', ' '].intercalate (f :: g :: gs) =
          (' ' :: f) ++ ',' :: (' ' :: [',', ' '].intercalate (g :: gs)) := by
        simp [List.intercalate, List.intersperse]
      rw [e, splitOn_append_cons _ hf, ih (by simp) (fun x hx => hc x (List.mem_cons_of_mem _ hx))]
      simp

theorem verificationCodeOf_text (c : PackageVerificationCode) (h : verificationCodeOk c = true) :
    verificationCodeOf (verificationCodeText c).toList = c := by
  obtain ⟨value, fs⟩ := c
  simp only [verificationCodeOk, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true] at h
  obtain ⟨⟨hv, hp⟩, hfs⟩ := h
  obtain ⟨hvne, hvw⟩ := isWord_iff.1 hv
  have hpar : '(' ∉ value.toList := not_mem_of_contains_false hp
  cases fs with
  | nil =>
    have e : (verificationCodeText ⟨value, []⟩).toList = value.toList := by
      simp [verificationCodeText]
    rw [e, verificationCodeOf, splitOnce_eq_none hpar]
    simp [trim_of_no_ws hvw]
  | cons f rest =>
    have hprop : ∀ g ∈ f :: rest, g.toList ≠ [] ∧ trim g.toList = g.toList ∧ ',' ∉ g.toList := by
      intro g hg
      have := hfs g hg
      simp only [bne_iff_ne, ne_eq, beq_iff_eq] at this
      obtain ⟨⟨⟨h1, h2⟩, h3⟩, _⟩ := this
      refine ⟨fun hnil => h1 ?_, h2, not_mem_of_contains_false h3⟩
      rw [← String.ofList_toList (s := g), hnil]
    let J : Chars := [',', ' '].intercalate ((f :: rest).map String.toList)
    have e : (verificationCodeText ⟨value, f :: rest⟩).toList =
        (value.toList ++ [' ']) ++ '(' :: (("excludes:".toList ++ ' ' :: J) ++ [')']) := by
      simp [verificationCodeText, String.toList_intercalate, J]
    have hpar' : '(' ∉ value.toList ++ [' '] := by
      intro hm
      rcases List.mem_append.1 hm with hm | hm
      · exact hpar hm
      · simp at hm
    have hrev : (("excludes:".toList ++ ' ' :: J) ++ [')']).reverse =
        ')' :: ("excludes:".toList ++ ' ' :: J).reverse := by simp
    have htl : trimLeft ("excludes:".toList ++ ' ' :: J) = "excludes:".toList ++ ' ' :: J :=
      trimLeft_cons_of_not_ws (x := 'e') (by decide)
    have hsplit : splitOn ',' (' ' :: J) = ((f :: rest).map String.toList).map (' ' :: ·) :=
      splitOn_comma_intercalate ((f :: rest).map String.toList) (by simp)
      (fun g hg => by
        obtain ⟨g', hg', rfl⟩ := List.mem_map.1 hg
        exact (hprop g' hg').2.2)
    have hmap : (((f :: rest).map String.toList).map (' ' :: ·)).map trim =
        (f :: rest).map String.toList := by
      rw [List.map_map, List.map_map]
      apply List.map_congr_left
      intro g hg
      simp only [Function.comp]
      rw [trim_cons_ws (by decide)]
      exact (hprop g hg).2.1
    have hfilter : ((f :: rest).map String.toList).filter (!·.isEmpty) =
        (f :: rest).map String.toList := by
      apply List.filter_eq_self.2
      intro g hg
      obtain ⟨g', hg', rfl⟩ := List.mem_map.1 hg
      have := (hprop g' hg').1
      cases hh : g'.toList with
      | nil => exact absurd hh this
      | cons _ _ => rfl
    rw [e, verificationCodeOf, splitOnce_append _ hpar']
    simp only [hrev, List.reverse_reverse, htl, stripPrefix_append, Option.getD_some, hsplit, hmap,
      hfilter, trim_append_ws (c := ' ') (by decide) hvw hvne, S_toList]
    have hS : List.map S (List.map String.toList (f :: rest)) = f :: rest := by
      rw [List.map_map]
      have : (S ∘ String.toList) = id := by funext x; simp
      rw [this, List.map_id]
    rw [hS]

end Bomsmith.Spdx2.TagValue
