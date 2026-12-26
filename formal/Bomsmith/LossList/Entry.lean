import Bomsmith.LossList.Patch

/-! `docs/loss-list.md`, "Entries". -/

namespace Bomsmith.LossList

open Lean (Json)

structure Entry where
  place : Place
  original : Option Written
  converted : Option Written
  kind : String
  detail : String

def pointer (p : Place) : String :=
  let escape (k : String) := (k.replace "~" "~0").replace "/" "~1"
  String.join (p.path.map ("/" ++ escape ·)) ++ if p.isArrayMember then "/-" else ""

/-- A key named `-` at the end of a path is written `~2`, which RFC 6901 does not use. -/
def pointerOf (p : Place) : String :=
  match p.isArrayMember, p.path.getLast? with
  | false, some "-" => pointer { p with path := p.path.dropLast } ++ "/~2"
  | _, _ => pointer p

def placeOf (element text : String) : Place :=
  let unescape (k : String) := (k.replace "~1" "/").replace "~0" "~"
  let parts := (text.splitOn "/").drop 1
  match parts.getLast? with
  | some "-" => ⟨element, parts.dropLast.map unescape, true⟩
  | some "~2" => ⟨element, parts.dropLast.map unescape ++ ["-"], false⟩
  | _ => ⟨element, parts.map unescape, false⟩

def Entry.action (e : Entry) : String :=
  match e.original, e.converted with
  | some _, some _ => "rewritten"
  | none, some _ => "synthesized"
  | _, none => "dropped"

def singleValued (ws : List Written) : Std.HashMap Place Written :=
  (ws.filter (!·.fact.place.isArrayMember)).foldl (init := ∅) fun m w => m.insert w.fact.place w

def entries (p : Patch) (back : List Written) (explain : Place → Option Json → Option Json → String × String) : List Entry :=
  let gone := Std.HashSet.ofList p.removed
  let removed := back.filter (gone.contains ·.fact)
  let at_ := singleValued removed
  let pairs := p.added.map fun w => (w, at_.get? w.fact.place)
  let paired := Std.HashSet.ofList (pairs.filterMap fun (_, v) => v.map (·.fact))
  let entry (place : Place) (original converted : Option Written) : Entry :=
    let (kind, detail) := explain place (original.map (·.json)) (converted.map (·.json))
    { place, original, converted, kind, detail }
  pairs.map (fun (w, v) => entry w.fact.place (some w) v) ++
    (removed.filter (!paired.contains ·.fact)).map fun w => entry w.fact.place none (some w)

def patchOf (es : List Entry) : Patch :=
  { removed := es.filterMap (·.converted.map (·.fact)), added := es.filterMap (·.original) }

theorem singleValued_mem {ws : List Written} {q : Place} {v : Written} (h : (singleValued ws).get? q = some v) : v ∈ ws := by
  unfold singleValued at h
  rw [Std.HashMap.get?_eq_getElem?] at h
  have key : ∀ (l : List Written), (∀ w ∈ l, w ∈ ws) → ∀ (m : Std.HashMap Place Written),
      (∀ (q : Place) (v : Written), m[q]? = some v → v ∈ ws) →
      ∀ (q : Place) (v : Written), (l.foldl (fun m w => m.insert w.fact.place w) m)[q]? = some v → v ∈ ws := by
    intro l
    induction l with
    | nil => intro _ m hm; exact hm
    | cons w l ih =>
      intro hl m hm
      refine ih (fun x hx => hl x (List.mem_cons_of_mem _ hx)) _ ?_
      intro q v hv
      rw [Std.HashMap.getElem?_insert] at hv
      split at hv
      · cases hv; exact hl _ List.mem_cons_self
      · exact hm q v hv
  exact key _ (fun w hw => (List.mem_filter.1 hw).1) ∅ (by simp) q v h

theorem patchOf_added (p : Patch) (back : List Written) (explain) : (patchOf (entries p back explain)).added = p.added := by
  simp [patchOf, entries, List.filterMap_append, List.filterMap_map, Function.comp_def]

theorem patchOf_removed (p : Patch) (back : List Written) (explain) (f : Fact) (hb : holds back f) :
    f ∈ (patchOf (entries p back explain)).removed ↔ f ∈ p.removed := by
  obtain ⟨w, hw, rfl⟩ := List.mem_map.1 hb
  simp only [patchOf, entries, List.filterMap_append, List.filterMap_map, List.mem_append, List.mem_filterMap,
    Function.comp_def, List.mem_filter]
  constructor
  · rintro (⟨a, _, h⟩ | ⟨v, ⟨⟨_, hv⟩, _⟩, h⟩)
    · obtain ⟨v, hv, he⟩ := Option.map_eq_some_iff.1 h
      have := (List.mem_filter.1 (singleValued_mem hv)).2
      rw [← he]; simpa using this
    · simp only [Option.map_some, Option.some.injEq] at h
      rw [← h]; simpa using hv
  · intro h
    by_cases hp : (Std.HashSet.ofList ((p.added.map fun a => (a, (singleValued (back.filter
        ((Std.HashSet.ofList p.removed).contains ·.fact))).get? a.fact.place)).filterMap fun (_, v) => v.map (·.fact))).contains w.fact = true
    · left
      simp only [Std.HashSet.contains_ofList, List.contains_eq_mem, decide_eq_true_eq, List.mem_filterMap, List.mem_map] at hp
      obtain ⟨_, ⟨a, ha, rfl⟩, he⟩ := hp
      exact ⟨a, ha, by simpa using he⟩
    · right
      exact ⟨w, ⟨⟨hw, by simpa using h⟩, by simpa using hp⟩, rfl⟩

theorem apply_entries (input back : List Written) (explain) (f : Fact) :
    holds ((patchOf (entries (patch input back) back explain)).apply back) f ↔ holds input f := by
  rw [← apply_patch input back f]
  simp only [holds, Patch.apply, patchOf_added, List.map_append, List.mem_append]
  refine or_congr_left ?_
  simp only [List.mem_map, List.mem_filter]
  refine exists_congr fun w => and_congr_left fun _ => and_congr_right fun hw => ?_
  have := patchOf_removed (patch input back) back explain w.fact (List.mem_map_of_mem hw)
  simp only [Std.HashSet.contains_ofList, List.contains_eq_mem, Bool.not_eq_true', decide_eq_false_iff_not, this]

theorem lost_iff_listed (input back : List Written) (explain) (w : Written) :
    (∃ e ∈ entries (patch input back) back explain, e.original = some w) ↔ w ∈ input ∧ ¬ holds back w.fact := by
  rw [← mem_added, ← patchOf_added (patch input back) back explain]
  simp [patchOf, List.mem_filterMap]

def valueJson (key : String) (w : Written) : String × Json :=
  match w.fact.value with
  | .link id => (key ++ "Element", id)
  | .text _ => (key, w.json)

def Entry.toJson (e : Entry) : Json :=
  .mkObj ([("kind", .str e.kind), ("action", .str e.action),
    ("location", .mkObj [("element", .str e.place.element), ("field", .str (pointerOf e.place))])] ++
    (e.original.map (valueJson "original")).toList ++ (e.converted.map (valueJson "converted")).toList ++
    [("detail", .str e.detail)])

def Entry.ofJson (j : Json) : Except String Entry := do
  let location ← j.getObjVal? "location"
  let field ← location.getObjValAs? String "field"
  unless field.startsWith "/" do throw "the field of an entry is no JSON Pointer"
  let place := placeOf (← location.getObjValAs? String "element") field
  let value (key : String) : Except String (Option Written) := do
    match j.getObjVal? key, j.getObjVal? (key ++ "Element") with
    | .ok _, .ok _ => throw s!"an entry has both {key} and {key}Element"
    | .ok v, .error _ => return some ⟨⟨place, .text (canonicalText v)⟩, v⟩
    | .error _, .ok (.str id) => return some ⟨⟨place, .link id⟩, .str id⟩
    | .error _, .ok _ => throw s!"{key}Element is not a string"
    | .error _, .error _ => return none
  let e : Entry := { place, original := ← value "original", converted := ← value "converted",
                     kind := ← j.getObjValAs? String "kind", detail := ← j.getObjValAs? String "detail" }
  if e.original.isNone && e.converted.isNone then throw "an entry has no value"
  unless (← j.getObjValAs? String "action") == e.action do throw "the action of an entry does not agree with its values"
  return e

structure Losses where
  convertedOnly : List String
  entries : List Entry

def losses (f : Format) (input back : Json) (explain : Place → Option Json → Option Json → String × String) : Losses :=
  let (input, back) := (f.normal input, f.normal back)
  let (inInput, inBack) := (f.elements input, f.elements back)
  let elements := inInput.filter inBack.contains
  let back := facts f elements back
  { convertedOnly := (inBack.toList.filter (!elements.contains ·)).mergeSort
    entries := entries (patch (facts f elements input) back) back explain }

def fitting (f : Format) (elements : Std.HashSet String) (back : List Written) (es : List Entry) : List Entry × List Entry :=
  let has := factSet back
  let group (place : Place) (w : Written) : Place × String :=
    (place, ((w.json.getObjVal? "type").toOption.map (·.compress)).getD "")
  let changedGroups : Std.HashSet (Place × String) := .ofList (es.filterMap fun e =>
    e.converted.bind fun w => if e.place.isArrayMember && !has.contains w.fact then some (group e.place w) else none)
  let inChangedGroup (e : Entry) (w : Written) : Bool := e.place.isArrayMember && changedGroups.contains (group e.place w)
  let isShown (e : Entry) (w : Written) : Bool := has.contains w.fact && !inChangedGroup e w
  let removed := factSet (es.filterMap fun e => e.converted.filter (isShown e))
  let kept := (back.filter (!removed.contains ·.fact)).map (·.fact.place)
  let above := kept.flatMap fun p => (List.range p.path.length).map fun n => ⟨p.element, p.path.take n, false⟩
  let single : Std.HashSet Place := .ofList (above ++ kept.filter (!·.isArrayMember))
  let filled : Std.HashSet Place := kept.foldl (fun s p => s.insert { p with isArrayMember := false }) single
  let isAddedAgain (w : Written) : Bool := match w.fact.value with
    | .link _ => false
    | .text _ => (f.identifier? w.json).any elements.contains
  es.partition fun e => match e.original, e.converted with
    | _, some w => isShown e w
    | original, none =>
        !(original.any fun w => isAddedAgain w || inChangedGroup e w) &&
          !(if e.place.isArrayMember then single.contains { e.place with isArrayMember := false } else filled.contains e.place)

structure Restored where
  document : Json
  notApplied : List Entry

def inOnePlace (facts : List Written) : Bool :=
  let links := facts.filterMap fun w => match w.fact.value with
    | .link id => some id
    | .text _ => none
  (Std.HashSet.ofList links).size == links.length

def restore (f : Format) (l : Losses) (outputMatches : Bool) (back : Json) : Except String Restored := do
  let back := f.normal back
  let elements := l.convertedOnly.foldl (·.erase ·) (f.elements back)
  let back := facts f elements back
  let (es, notApplied) := if outputMatches then (l.entries, []) else fitting f elements back l.entries
  let facts := (patchOf es).apply back
  unless inOnePlace facts do throw "the loss list puts one element in two places"
  let document := document facts
  let inDocument := factSet (LossList.facts f elements document)
  let lost := es.filter fun e => !(e.original.all (inDocument.contains ·.fact))
  return { document, notApplied := notApplied ++ lost }

end Bomsmith.LossList
