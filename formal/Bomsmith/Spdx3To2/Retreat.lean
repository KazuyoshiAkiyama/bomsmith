import Bomsmith.Spdx2.Json
import Bomsmith.Spdx3To2.Read

/-!
The retreated entry that the conversion to SPDX 3 retreats into a `CdxPropertiesExtension`
(`docs/conversion-rules.md` section 11, "Retreated entries").
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Json
open Bomsmith.Spdx2To3.Terms

structure Retreated where
  site : Site
  node : Term
  name : String
  value : String

def parseRetreated (s : String) : R JV := Lean.Json.parse s >>= ofLean

def propertyEntryRules : List (PropRule (String × String)) :=
  [textRule P.cdxPropName "(the kind of the entry)" fun a v => (v, a.2),
   textRule P.cdxPropValue "(the retreated entry)" fun a v => (a.1, v)]

def extensionRules : List (PropRule (List Retreated)) :=
  [{ predicate := P.cdxProperty, target := "(the retreated entries)", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do
       let mut a := a
       for v in vs do
         let some (name, value) ← readChild propertyEntryRules c site P.cdxProperty C.cdxPropertyEntry v ("", "")
           | continue
         a := a ++ [{ site, node := v, name, value }]
       return a }]

def readRetreated (c : Ctx) (site : Site) (vs : List Term) : M (List Retreated) := do
  let mut out := []
  for v in vs do
    let some found ← readChild extensionRules c site P.extension C.cdxPropertiesExtension v [] | continue
    if found.isEmpty then propLoss c site P.extension v
    out := out ++ found
  return out

end Bomsmith.Spdx3To2
