import Bomsmith.Proofs.TagValue.Chars

/-!
P1 E1: the lexical layer of tag-value. `lexLines_renderLines`: rendering
`Tag: value` lines and lexing them gives the lines back, without warnings
(statement approved by the user on 2026-12-05).
-/

namespace Bomsmith.Spdx2.TagValue

/-- A tag as `toLines` writes them: not empty, no colon, no white space, not a
comment. -/
def tagOk (t : String) : Bool :=
  isWord t && !t.toList.contains ':' && t.toList.head? != some '#'

theorem textOpen_eq : textOpen = ['<', 't', 'e', 'x', 't', '>'] := by decide

theorem textClose_eq : textClose = '<' :: ['/', 't', 'e', 'x', 't', '>'] := by decide

theorem nl_not_mem_textOpen : '\n' ∉ textOpen := by decide

theorem nl_not_mem_textClose : '\n' ∉ textClose := by decide

/-- `</text>` is found where it is written when the value holds none: it does
not overlap itself. -/
theorem findSub_textClose_append {v : Chars} (rest : Chars) (h : findSub textClose v = none) :
    findSub textClose (v ++ textClose ++ rest) = some (v, rest) := by
  rw [textClose_eq] at h ⊢
  exact findSub_append_self (by decide) rest h

/-- What `tagOk` says of the characters of a tag. -/
structure TagChars (tg : Chars) : Prop where
  ne : tg ≠ []
  ws : ∀ y ∈ tg, isWs y = false
  colon : ':' ∉ tg
  hash : tg.head? ≠ some '#'

theorem tagChars_of_tagOk {t : String} (h : tagOk t = true) : TagChars t.toList := by
  simp only [tagOk, isWord, Bool.and_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq] at h
  obtain ⟨⟨⟨he, hws⟩, hcol⟩, hhash⟩ := h
  refine ⟨fun hnil => ?_, ?_, ?_, hhash⟩
  · have : t = "" := by rw [← String.ofList_toList (s := t), hnil]
    rw [String.isEmpty_iff.2 this] at he
    exact absurd he (by decide)
  · intro y hy
    cases hw : isWs y with
    | false => rfl
    | true =>
      have : t.toList.any isWs = true := List.any_eq_true.2 ⟨y, hy, hw⟩
      rw [this] at hws; exact absurd hws (by decide)
  · intro hm
    have : t.toList.contains ':' = true := List.contains_iff_mem.2 hm
    rw [this] at hcol; exact absurd hcol (by decide)

/-! ### One line -/

/-- The first line of a `Tag: value`. -/
theorem lexStep_tagged (st : LexSt) (n : Nat) {tg : Chars} (rest : Chars) (hp : st.pending = none)
    (h : TagChars tg) :
    lexStep st n (S (tg ++ [':', ' '] ++ rest)) =
      match stripPrefix textOpen (trimLeft rest) with
      | some body =>
        match findSub textClose body with
        | some (before, _) => { st with out := (n, ⟨S tg, S before⟩) :: st.out }
        | none => { st with pending := some (n, S tg, [body]) }
      | none => { st with out := (n, ⟨S tg, S (trimRight (trimLeft rest))⟩) :: st.out } := by
  cases htg : tg with
  | nil => exact absurd htg h.ne
  | cons x xs =>
    subst htg
    have hx : isWs x = false := h.ws x (by simp)
    have hh : x ≠ '#' := fun e => h.hash (by simp [e])
    obtain ⟨t, ht⟩ := trim_cons_of_not_ws (s := xs ++ ':' :: ' ' :: rest) hx
    have hsp : splitOnce ':' (x :: (xs ++ ':' :: ' ' :: rest)) = some (x :: xs, ' ' :: rest) :=
      splitOnce_append (a := x :: xs) (' ' :: rest) h.colon
    have htl : trimLeft (' ' :: rest) = trimLeft rest := trimLeft_cons_of_ws (by decide)
    have htt : trim (x :: xs) = x :: xs := trim_of_no_ws h.ws
    simp only [lexStep, hp, toList_S, List.cons_append, List.append_assoc, List.nil_append, ht,
      List.isEmpty_cons, List.head?_cons, Bool.false_or, hsp, htl, htt]
    have hb : (some x == some '#') = false := by simp [hh]
    simp only [hb, Bool.false_eq_true, ite_false]
    rfl

theorem lexStep_bare (st : LexSt) (n : Nat) {tg v : Chars} (hp : st.pending = none)
    (h : TagChars tg) (hv : needsText v = false) :
    lexStep st n (S (tg ++ [':', ' '] ++ v)) = { st with out := (n, ⟨S tg, S v⟩) :: st.out } := by
  simp only [needsText, Bool.or_eq_false_iff] at hv
  obtain ⟨⟨⟨_, h2⟩, h3⟩, h4⟩ := hv
  have hl : trimLeft v = v := trimLeft_of_head h2
  have hr : trimRight v = v := trimRight_of_getLast h3
  have hs : stripPrefix textOpen v = none := by
    cases hq : stripPrefix textOpen v with
    | none => rfl
    | some r => simp [hq] at h4
  rw [lexStep_tagged st n v hp h, hl, hs, hr]

theorem lexStep_text (st : LexSt) (n : Nat) {tg : Chars} (body : Chars) (hp : st.pending = none)
    (h : TagChars tg) :
    lexStep st n (S (tg ++ [':', ' '] ++ (textOpen ++ body))) =
      match findSub textClose body with
      | some (before, _) => { st with out := (n, ⟨S tg, S before⟩) :: st.out }
      | none => { st with pending := some (n, S tg, [body]) } := by
  have hl : trimLeft (textOpen ++ body) = textOpen ++ body := by
    rw [textOpen_eq]; exact trimLeft_cons_of_not_ws (by decide)
  rw [lexStep_tagged st n _ hp h, hl, stripPrefix_append]

/-- A line read while a `<text>` is open. -/
theorem lexStep_pending (st : LexSt) (n start : Nat) (tag : String) (acc : List Chars)
    (line : Chars) (hp : st.pending = some (start, tag, acc)) :
    lexStep st n (S line) =
      match findSub textClose line with
      | some (before, _) =>
        { st with pending := none,
                  out := (start, ⟨tag, S (joinWith '\n' (before :: acc).reverse)⟩) :: st.out }
      | none => { st with pending := some (start, tag, line :: acc) } := by
  simp only [lexStep, hp, toList_S]
  cases findSub textClose line <;> rfl

/-! ### Several lines -/

/-- `lexLines`' fold, from any state. -/
def lexFold (st : LexSt) (n : Nat) (lines : List String) : LexSt × Nat :=
  lines.foldl (fun (st, n) l => (lexStep st n l, n + 1)) (st, n)

theorem lexFold_nil (st : LexSt) (n : Nat) : lexFold st n [] = (st, n) := rfl

theorem lexFold_cons (st : LexSt) (n : Nat) (l : String) (ls : List String) :
    lexFold st n (l :: ls) = lexFold (lexStep st n l) (n + 1) ls := rfl

theorem lexFold_append (st : LexSt) (n : Nat) (a b : List String) :
    lexFold st n (a ++ b) = lexFold (lexFold st n a).1 (lexFold st n a).2 b := by
  simp only [lexFold, List.foldl_append]

/-- The lines of an open `<text>` up to the one that closes it. -/
theorem lexFold_pending (more : List Chars) (hne : more ≠ [])
    (hmore : ∀ s ∈ more, findSub textClose s = none) (st : LexSt) (n start : Nat) (tag : String)
    (acc : List Chars) (hp : st.pending = some (start, tag, acc)) :
    ∃ k, lexFold st n ((appendLast more textClose).map S) =
      ({ st with pending := none,
                 out := (start, ⟨tag, S (joinWith '\n' (acc.reverse ++ more))⟩) :: st.out }, k) := by
  induction more generalizing st n acc with
  | nil => exact absurd rfl hne
  | cons x rest ih =>
    cases rest with
    | nil =>
      refine ⟨n + 1, ?_⟩
      have hf : findSub textClose (x ++ textClose) = some (x, []) := by
        simpa using findSub_textClose_append [] (hmore x (by simp))
      simp only [appendLast, List.map_cons, List.map_nil, lexFold_cons, lexFold_nil,
        lexStep_pending st n start tag acc _ hp, hf, List.reverse_cons]
    | cons y ys =>
      have hx : findSub textClose x = none := hmore x (by simp)
      have hst : lexStep st n (S x) = { st with pending := some (start, tag, x :: acc) } := by
        rw [lexStep_pending st n start tag acc x hp, hx]
      obtain ⟨k, hk⟩ := ih (by simp) (fun s hs => hmore s (List.mem_cons_of_mem _ hs))
        { st with pending := some (start, tag, x :: acc) } (n + 1) (x :: acc) rfl
      refine ⟨k, ?_⟩
      simp only [appendLast, List.map_cons, lexFold_cons, hst]
      rw [hk]
      simp

/-- Lexing the lines of one `Tag: value` adds it. -/
theorem lexFold_renderLine (st : LexSt) (n : Nat) (l : Line) (hp : st.pending = none)
    (ht : tagOk l.tag = true) (hv : valueOk l.value = true) :
    ∃ m k, lexFold st n (renderLine l) = ({ st with out := (m, l) :: st.out }, k) := by
  have htc := tagChars_of_tagOk ht
  obtain ⟨out, pending, warnings⟩ := st
  simp only at hp
  subst hp
  by_cases hn : needsText l.value.toList = true
  · have hf : findSub textClose l.value.toList = none := by
      simp only [valueOk, hn, Bool.not_true, Bool.false_or, Option.isNone_iff_eq_none] at hv
      exact hv
    cases hsp : splitOn '\n' l.value.toList with
    | nil => exact absurd hsp (splitOn_ne_nil _ _)
    | cons v0 more =>
      have hjoin : joinWith '\n' (v0 :: more) = l.value.toList := by
        rw [← hsp]; exact joinWith_splitOn _ _
      have hall : ∀ s ∈ v0 :: more, findSub textClose s = none :=
        findSub_none_of_joinWith (c := '\n') (by rw [hjoin]; exact hf)
      have h1 : splitOn '\n' (l.value.toList ++ textClose) = appendLast (v0 :: more) textClose := by
        rw [splitOn_append_right nl_not_mem_textClose, hsp]
      cases more with
      | nil =>
        have hv0 : v0 = l.value.toList := by simpa [joinWith] using hjoin
        subst hv0
        have hsplit : splitOn '\n' (textOpen ++ l.value.toList ++ textClose) =
            [textOpen ++ (l.value.toList ++ textClose)] := by
          rw [List.append_assoc]
          exact splitOn_append_left nl_not_mem_textOpen (by rw [h1]; rfl)
        have hfind : findSub textClose (l.value.toList ++ textClose) = some (l.value.toList, []) := by
          simpa using findSub_textClose_append [] hf
        refine ⟨n, n + 1, ?_⟩
        simp only [renderLine, hn, ite_true, hsplit, List.map_nil, lexFold_cons, lexFold_nil]
        rw [lexStep_text _ n _ rfl htc, hfind]
        simp
      | cons m ms =>
        have hsplit : splitOn '\n' (textOpen ++ l.value.toList ++ textClose) =
            (textOpen ++ v0) :: appendLast (m :: ms) textClose := by
          rw [List.append_assoc]
          exact splitOn_append_left nl_not_mem_textOpen (by rw [h1]; rfl)
        obtain ⟨k, hk⟩ := lexFold_pending (m :: ms) (by simp)
          (fun s hs => hall s (List.mem_cons_of_mem _ hs))
          { out := out, pending := some (n, S l.tag.toList, [v0]), warnings := warnings }
          (n + 1) n (S l.tag.toList) [v0] rfl
        refine ⟨n, k, ?_⟩
        simp only [renderLine, hn, ite_true, hsplit, lexFold_cons]
        rw [lexStep_text _ n _ rfl htc, hall v0 (by simp)]
        simp only [hk]
        simp [hjoin]
  · have hn' : needsText l.value.toList = false := by simpa using hn
    refine ⟨n, n + 1, ?_⟩
    simp only [renderLine, hn', Bool.false_eq_true, ite_false, lexFold_cons, lexFold_nil]
    rw [lexStep_bare _ n rfl htc hn']
    simp

theorem lexFold_blank (st : LexSt) (n : Nat) (hp : st.pending = none) :
    lexFold st n [""] = (st, n + 1) := by
  have : "".toList = [] := rfl
  simp [lexFold_cons, lexFold_nil, lexStep, hp, this, trim, trimLeft, trimRight]

theorem lexFold_renderLines (ls : List Line)
    (h : ∀ l ∈ ls, tagOk l.tag = true ∧ valueOk l.value = true) (st : LexSt) (n : Nat)
    (hp : st.pending = none) :
    ∃ out k, lexFold st n (renderLines ls) = ({ st with out := out ++ st.out }, k) ∧
      out.map (·.2) = ls.reverse := by
  induction ls generalizing st n with
  | nil => exact ⟨[], n, rfl, rfl⟩
  | cons l ls ih =>
    obtain ⟨ht, hv⟩ := h l (by simp)
    have hsplit : renderLines (l :: ls) =
        (if starters.contains l.tag then [""] else []) ++ (renderLine l ++ renderLines ls) := by
      simp [renderLines]
    have hblank : ∃ n', lexFold st n (if starters.contains l.tag then [""] else []) = (st, n') := by
      split
      · exact ⟨n + 1, lexFold_blank st n hp⟩
      · exact ⟨n, rfl⟩
    obtain ⟨n', hn'⟩ := hblank
    obtain ⟨m, k, hk⟩ := lexFold_renderLine st n' l hp ht hv
    obtain ⟨out, k', hk', hout⟩ := ih (fun x hx => h x (List.mem_cons_of_mem _ hx))
      { st with out := (m, l) :: st.out } k hp
    refine ⟨out ++ [(m, l)], k', ?_, by simp [hout]⟩
    rw [hsplit, lexFold_append, hn', lexFold_append, hk, hk']
    simp

/-- Lexical layer: rendering lines and lexing them gives the lines back,
without warnings. -/
theorem lexLines_renderLines (ls : List Line)
    (h : ∀ l ∈ ls, tagOk l.tag = true ∧ valueOk l.value = true) :
    (lexLines (renderLines ls)).2 = [] ∧ (lexLines (renderLines ls)).1.map (·.2) = ls := by
  obtain ⟨out, k, hk, hout⟩ := lexFold_renderLines ls h {} 1 rfl
  have hfold : (renderLines ls).foldl (fun (st, n) l => (lexStep st n l, n + 1))
      (({} : LexSt), 1) = lexFold {} 1 (renderLines ls) := rfl
  simp only [lexLines, hfold, hk]
  simp [hout]

end Bomsmith.Spdx2.TagValue
