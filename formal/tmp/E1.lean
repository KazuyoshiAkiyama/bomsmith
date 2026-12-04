import Bomsmith.Spdx2.TagValue
open Bomsmith.Spdx2.TagValue

example : "<text>".toList = ['<','t','e','x','t','>'] := by rfl
example : "<text>".toList = ['<','t','e','x','t','>'] := by decide
example : "<text>".toList = ['<','t','e','x','t','>'] := by simp
example (l : List Char) : (String.ofList l).toList = l := by simp
example (s : String) : String.ofList s.toList = s := by simp
example (a b : String) : (a ++ b).toList = a.toList ++ b.toList := by simp
example (s : String) : s.isEmpty = s.toList.isEmpty := by simp
example : "true".toLower = "true" := by decide
example : ("false".toLower == "true") = false := by decide
example : "true".toLower = "true" := by rfl
example (n : Nat) : (toString n).toNat? = some n := by simp
example (a b : Nat) : s!"{a}:{b}" = toString a ++ ":" ++ toString b := by rfl
example (xs : List String) : (", ".intercalate xs).toList = (xs.map String.toList).intersperse ", ".toList |>.flatten := by simp
#check @String.toList_ofList
#check @String.ofList_toList
#check @String.toList_append
#check @Nat.toNat?_repr
#check @String.toNat?_repr
#check @Nat.repr_toNat?
example : isWord "PackageName" = true := by decide
example : isWord "PackageName" = true := by rfl
example : isWord "PackageName" = true := by simp [isWord]
