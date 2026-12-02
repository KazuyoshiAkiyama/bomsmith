import Bomsmith

open Bomsmith.Rdf

/-- `oracle decode FILE.nt`: read N-Triples, decode them into nodes and print
the counts (W3 / G0 condition 2). -/
def decodeCmd (path : String) : IO UInt32 := do
  let text ← IO.FS.readFile path
  match NTriples.parse text with
  | .error e => IO.eprintln s!"{path}: {e}"; return 2
  | .ok g =>
    match decode g with
    | none => IO.eprintln s!"{path}: a subject is a literal"; return 1
    | some m =>
      let known := m.nodes.filter (·.cls?.isSome)
      let unknown := (m.nodes.filter (fun n => n.cls?.isNone && !n.types.isEmpty)).flatMap (·.types)
      IO.println s!"{path}\ttriples={g.length}\tnodes={m.nodes.length}\tclassified={known.length}\tother-types={unknown.eraseDups}"
      return 0

def main (args : List String) : IO UInt32 := do
  match args with
  | ["decode", path] => decodeCmd path
  | _ => IO.eprintln "usage: oracle decode FILE.nt"; return 2
