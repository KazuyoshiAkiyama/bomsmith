import Bomsmith.Spdx3ToCdx.Convert

namespace Bomsmith.Spdx3ToCdx

open Bomsmith.Rdf
open Bomsmith.Spdx2To3 (shortTerm)
open Bomsmith.Spdx3To2 (sortedStrings)

def unsupported : String := "spdx3-to-cdx/unsupported"
def nodeIri : String := "spdx3-to-cdx/node-iri"
def unreadInput : String := "spdx3-to-cdx/unread-input"
def loneSurrogate : String := "spdx3-to-cdx/lone-surrogate"

def lossJson (pattern : String) (fields : List (String × String)) : Lean.Json :=
  .mkObj (("pattern", .str pattern) :: fields.map fun (k, v) => (k, .str v))

abbrev Content := Std.HashMap Term (List (String × Term))

def contentOf (g : Graph) : Content :=
  g.foldl (init := ∅) fun m t => match t.subject with
    | .bnode _ => m.insert t.subject ((t.predicate, t.object) :: m.getD t.subject [])
    | _ => m

structure Blanks where
  content : Content
  soleHolder : Std.HashMap Term Term
  sharedCreation : Std.HashSet Term

def Blanks.of (g : Graph) (sharedCreation : Std.HashSet Term) : Blanks :=
  let holders := g.foldl (init := (∅ : Std.HashMap Term (Option Term))) fun m t => match t.object with
    | .bnode _ => m.insert t.object (if m.contains t.object then none else some t.subject)
    | _ => m
  { content := contentOf g, soleHolder := holders.filterMap fun _ h => h, sharedCreation }

def Blanks.isNested (b : Blanks) (t : Term) : Bool :=
  b.content.contains t && b.soleHolder.contains t && !b.sharedCreation.contains t

def nestedDepth : Nat := 64

def Blanks.text (b : Blanks) : Nat → Term → String
  | _, .iri s => s
  | _, .literal l _ _ => l
  | n, .bnode s =>
    if b.sharedCreation.contains (.bnode s) then "(the creation information of the document)" else
    match n with
    | 0 => "_:" ++ s
    | n + 1 =>
      if b.isNested (.bnode s) then
        "{" ++ ", ".intercalate (sortedStrings (((b.content.getD (.bnode s) []).map fun (p, o) =>
          shortTerm p ++ " " ++ b.text n o))) ++ "}"
      else "_:" ++ s

def Blanks.shown (b : Blanks) : Nat → List Term → Std.HashSet Term → Std.HashSet Term
  | 0, _, seen => seen
  | n + 1, ts, seen =>
    let ts := ts.filter b.isNested
    if ts.isEmpty then seen
    else b.shown n (ts.flatMap fun t => (b.content.getD t []).map (·.2)) (seen.insertMany ts)

def Blanks.owner? (b : Blanks) : Nat → Term → Option Term
  | 0, _ => none
  | n + 1, t => match t, b.soleHolder.get? t with
    | .bnode _, some h => b.owner? n h
    | _, _ => some t

def Blanks.ownerText (b : Blanks) (t : Term) : String := b.text 0 ((b.owner? nestedDepth t).getD t)

def tripleLosses (g : Graph) (losses : List Triple) (sharedCreation : Std.HashSet Term) : List Lean.Json :=
  let b := Blanks.of g sharedCreation
  let held : Std.HashSet Term := .ofList (losses.map (·.object))
  let (inner, outer) := losses.partition fun t => b.isNested t.subject && held.contains t.subject
  let shown := b.shown nestedDepth (outer.map (·.object)) ∅
  let row (depth : Nat) (t : Triple) := (b.ownerText t.subject, shortTerm t.predicate, b.text depth t.object)
  let rows := outer.map (row nestedDepth) ++ (inner.filter (!shown.contains ·.subject)).map (row 0)
  (Spdx3To2.sortedOn (fun (s, p, v) => "\x00".intercalate [s, p, v]) rows).map fun (s, p, v) =>
    lossJson unsupported [("subject", s), ("property", p), ("detail", v)]

def reportJson (g : Graph) (o : Out) (unread surrogates : List (String × Lean.Json)) : Lean.Json :=
  let parts (pattern : String) := List.map fun (path, v) => lossJson pattern [("subject", path), ("detail", Lean.Json.compress v)]
  .mkObj [("losses", .arr (tripleLosses g o.losses o.sharedCreation ++
    o.otherIris.map (fun (iri, back) => lossJson nodeIri [("subject", iri), ("detail", back)]) ++
    parts unreadInput unread ++ parts loneSurrogate surrogates).toArray)]

end Bomsmith.Spdx3ToCdx
